// Permit issuance HTTP API skeleton (item 2, open application).
//
// Framework-free request handler wiring the key-free pieces
// together: wallet ownership proof (permit_ownership.mjs) -> name
// screening (name_screening.mjs) -> validation + rate limits +
// digest recomputation + hash-chained log (permit_signer.mjs).
// Everything stateful or secret is injected: the authority `sign`
// function, the IssuanceLog, the consumed-nonce set provider, and the
// launched-token index. This module holds no key material and opens no
// socket; a thin server adapter (node:http or a host framework) only
// has to parse JSON and pass { method, path, body } in.
//
// Routes:
//   POST /permits       open application with a wallet ownership
//                       proof (ownershipDeadline + ownershipSignature,
//                       EIP-712 over every launch param); 201 +
//                       permit + signature
//   POST /permits/recover
//                       lost-201 recovery: same body shape, but the
//                       proof is 'recover' purpose (PermitRecovery);
//                       re-signs the stored digest of the caller's
//                       already-issued live permit and returns 200 +
//                       the 201 body + recovered:true. Appends
//                       nothing, moves no quota (see below)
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
// - The ownership proof is mandatory and verified before any
//   provider read, screening, or signing (CC decision 2027-01-01):
//   only the launcher wallet can apply for its own slot, so nobody
//   can burn someone else's 1-live slot / daily budget. A failed
//   proof is 401 ownership_proof_failed and burns nothing. There
//   is no opt-out flag — a wiring that could disable it silently
//   would reopen slot-burning by config typo.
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
//   before either launched would both launch as copycats. The
//   reservation is cross-namespace (pass 51): after a key/stack
//   rotation the shared log still holds the old stack's pending
//   permits, and skipping them let the new stack re-issue a pair
//   the old stack had already promised (or launched, index lagging).
//   Pairs launched on a previous stack whose index this process
//   never reads are covered by screening.extraLaunched (pass 51),
//   merged into the screen's launched list.
// - Write-before-release: when `persistLogEntry` is injected
//   (issuance_log_store.mjs), the log entry must be durably persisted
//   before the 201 reply carries the signature. A persist failure
//   withholds the signature (503); the in-memory entry stays, so the
//   nonce is burned and the rate limit still counts the attempt.
// - Recovery (POST /permits/recover) exists because a 201 can be
//   lost in transit (disconnect after issuance): the permit is
//   live, the log entry stands, but the holder never saw the
//   signature, and re-applying only earns 409. Recovery re-signs
//   the STORED digest of the one live log entry matching the
//   proven params in this namespace — it mints nothing: no log
//   append, no nonce, no quota movement, and the digest is
//   recomputed from the entry's fields and must match before
//   signing, so a tampered entry signs nothing. It deliberately
//   skips screening and the launched index (the permit was
//   screened at issuance; an index outage must not strand a live
//   permit), but still reads the consumed set fail-closed —
//   twice (pass 59): once to select the match, and again after
//   the persist await, immediately before the single-use proof
//   claim, so a permit consumed while durability was being
//   confirmed is never re-delivered. No match — wrong
//   params, expired, consumed, another namespace — is one generic
//   404 permit_not_recoverable, so the endpoint is not an oracle
//   for which case applies; more than one live match (a log state
//   issuance cannot produce) is 503, never a guess. The recovery
//   proof is purpose-separated from issuance (PermitRecovery vs
//   PermitRequest) and single-use: its hash is claimed in memory
//   just before signing and pruned at the proof deadline, so a
//   captured recovery proof cannot be replayed to extract the
//   signature a second time. A proof that never reaches signing
//   (404/503) is not burned and may be retried within its window.
//   Recovery is also rate-limited per launcher (token bucket,
//   burst 5, refill 5/hour, in memory — a restart resets it):
//   the owner can mint fresh single-use proofs indefinitely, and
//   each successful recovery pays a full ML-DSA-65 sign inside
//   the serialized issuance queue, so without a cap one live
//   permit could saturate issuance for everyone. Legitimate
//   recovery is rare (a lost 201), so the cap is far above need.
//   The bucket is keyed on the launcher proven by the ownership
//   proof and checked only after that proof verifies, so it
//   cannot be probed or drained for someone else's address; a
//   rate-limited attempt burns neither the proof nor a token.
//   Durability for recovery is scoped to the matched entry: a
//   later entry stuck in the persist backlog must not strand an
//   already-durable permit (the backlog flush is best-effort
//   here; issuance keeps the hard circuit breaker below).
// - Error responses carry machine-readable codes only; signer/internal
//   failures never echo internal messages to the caller.

import {
  PermitRequestError, POLICY, hasValidAddressChecksum, validateLaunchParams, validatePolicy,
} from './permit_request.mjs';
import {
  consumedKey, issuePermit, launchParamsHash, namePairHash, permitDigest,
  verifyIssuanceLog,
} from './permit_signer.mjs';
import {
  OWNERSHIP_PROOF_MAX_WINDOW_SECONDS, verifyPermitOwnershipProof,
} from './permit_ownership.mjs';
import { screenTokenName, skeleton } from './name_screening.mjs';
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

/// Code-point cap without spreading an unbounded string first
/// (pass 29, cf. frontend_core exceedsCodePoints): [...value] on a
/// hostile megabyte name allocates a million-entry array before
/// the cap can reject it. UTF-16 length > 2*cap already proves
/// > cap code points, so the spread only runs on bounded input.
function withinCodePointCap(value, cap) {
  return (
    typeof value === 'string' && value !== '' &&
    (value.length <= cap || (value.length <= cap * 2 && [...value].length <= cap))
  );
}

/// Lone-surrogate check mirroring frontend_core (pass 34): a name
/// carrying one JSON-encodes as an escape the page decoder refuses,
/// so serving it made the whole listing unreadable instead of 503.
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

const BODY_FIELDS = new Set([
  'name',
  'symbol',
  'totalSupply',
  'creator',
  'launcher',
  'metadataHash',
  'ownershipDeadline',
  'ownershipSignature',
]);

const STATUS_BY_CODE = {
  invalid_params: 400,
  ownership_proof_failed: 401,
  permit_not_recoverable: 404,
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
/// policy, screening {extraReserved, extraBrands, extraLaunched}
/// (extraLaunched: [{name, symbol}] pairs launched on a previous
/// stack, screened as duplicates alongside getLaunched(); pass 51),
/// logVerifiedAtOpen (internal: the store already verified the full
/// chain at open, so health need not re-hash it on first call;
/// appended segments are still verified incrementally). Defaults: empty
/// consumed/launched (local dev only — production must wire the real
/// readers), wall clock, POLICY.
const API_OPTIONS = new Set([
  'chainId', 'permitAddress', 'sign', 'log', 'getConsumed', 'getLaunched',
  'persistLogEntry', 'persistedLogSeq', 'authorityPk', 'authorityPkHash',
  'nowSeconds', 'policy', 'screening', 'logVerifiedAtOpen',
]);

export function createPermitApi(options = {}) {
  // Unknown options are operator typos (pass 29): a misspelled
  // `polciy`/`screeningg` used to be silently dropped by
  // destructuring, so the service ran on the default policy/screen
  // the operator thought they had replaced. Fail at startup.
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('createPermitApi options must be an object');
  }
  for (const key of Object.keys(options)) {
    if (!API_OPTIONS.has(key)) throw new TypeError(`unknown createPermitApi option: ${key}`);
  }
  const {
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
  } = options;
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
    typeof log.entryAt !== 'function' || typeof log.entriesRange !== 'function' ||
    typeof log.entriesForLauncher !== 'function'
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
  // Unknown screening keys and skeleton-empty extras (pass 29): a
  // typo'd `extraReservedd` silently dropped the operator's
  // reservations, and an extra like '!!!' passed startup only for
  // every POST to fail screening as invalid_screening_options —
  // an operator config error must fail here, not per request.
  for (const key of Object.keys(screening)) {
    if (key !== 'extraReserved' && key !== 'extraBrands' && key !== 'extraLaunched') {
      throw new TypeError(`unknown screening option: ${key}`);
    }
  }
  for (const field of ['extraReserved', 'extraBrands']) {
    const value = screening[field];
    // Index loop (pass 52): .some skips holes, so a sparse extras
    // array passed startup and then failed every POST screening.
    // Count/length caps (pass 53): brand containment scans every
    // extra per POST inside the serialized issuance queue, so an
    // unbounded operator list is unbounded per-request work.
    let bad = value !== undefined && !Array.isArray(value);
    if (!bad && Array.isArray(value)) {
      if (value.length > 4096) bad = true;
      for (let i = 0; !bad && i < value.length; i++) {
        if (
          typeof value[i] !== 'string' || value[i].length > 512 ||
          skeleton(value[i]) === ''
        ) {
          bad = true;
        }
      }
    }
    if (bad) {
      throw new TypeError(
        `screening.${field} must be an array of at most 4096 strings ` +
        'of at most 512 characters with a non-empty skeleton',
      );
    }
  }
  // extraLaunched shape (pass 51): {name, symbol} pairs launched on
  // a previous stack (rotation), screened as duplicates. Same
  // startup fail-closed rule as the other extras: a malformed entry
  // (missing/extra keys, non-string, over the launched-index caps,
  // skeleton-empty) must refuse startup, not silently drop that
  // pair from duplicate detection. Index loop, not .some/.every:
  // holes in a sparse array must not skip validation (pass 29).
  if (screening.extraLaunched !== undefined && !Array.isArray(screening.extraLaunched)) {
    throw new TypeError('screening.extraLaunched must be an array of {name, symbol} pairs');
  }
  const extraLaunchedInput = screening.extraLaunched ?? [];
  // Count cap (pass 54, cf. pass 53 extras): every entry is
  // skeletonized at startup and merged into the per-POST screen,
  // so an unbounded operator list (a wrong file with millions of
  // pairs) is unbounded startup + per-request work inside the
  // serialized issuance queue. 100k previous-stack launches is
  // already far past any real rotation snapshot.
  if (extraLaunchedInput.length > 100_000) {
    throw new TypeError(
      'screening.extraLaunched must contain at most 100000 {name, symbol} pairs',
    );
  }
  for (let i = 0; i < extraLaunchedInput.length; i++) {
    const entry = extraLaunchedInput[i];
    if (
      entry === null || typeof entry !== 'object' || Array.isArray(entry) ||
      Object.keys(entry).some((k) => k !== 'name' && k !== 'symbol') ||
      !withinCodePointCap(entry.name, 256) || skeleton(entry.name) === '' ||
      !withinCodePointCap(entry.symbol, 64) || skeleton(entry.symbol) === ''
    ) {
      throw new TypeError(
        'screening.extraLaunched entries must be {name, symbol} strings ' +
        'within the launched-index caps with non-empty skeletons',
      );
    }
  }
  // Private frozen copies (pass 34): screening caches skeletonized
  // extras by frozen-array identity, so the per-POST screen stops
  // re-skeletoning the operator's whole list; a copy also means
  // later mutation of the caller's array cannot silently change
  // what is screened (same snapshot rule as the authority blob).
  const extraReserved = Object.freeze([...(screening.extraReserved ?? [])]);
  const extraBrands = Object.freeze([...(screening.extraBrands ?? [])]);
  // Frozen {name, symbol} copies (pass 51), same snapshot rule:
  // the merged launched list below is identity-cached for the
  // screen's pair cache, so entries must not mutate under it.
  const extraLaunched = Object.freeze(
    extraLaunchedInput.map((e) => Object.freeze({ name: e.name, symbol: e.symbol })),
  );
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
    // Query shape (pass 34): a non-string query was String()-coerced
    // by URLSearchParams ({} read as no params, 5 as "5"), silently
    // serving a page the caller never asked for. The HTTP adapter
    // always passes a string; direct callers get the same refusal
    // as any other malformed page parameter.
    if (
      query !== undefined && query !== null &&
      typeof query !== 'string' && !(query instanceof URLSearchParams)
    ) {
      return { error: errorReply('invalid_params', 'query must be a string') };
    }
    const params =
      query instanceof URLSearchParams ? query : new URLSearchParams(query ?? '');
    // Unknown parameters are rejected (pass 40), not ignored: a
    // typo'd `AFTER=500` silently served the first page, so the
    // caller paged from a cursor it never asked for (and a
    // last-wins proxy could read yet another page from the same
    // URL). Only after/limit exist on the paged GETs.
    for (const key of params.keys()) {
      if (key !== 'after' && key !== 'limit') {
        return { error: errorReply('invalid_params', 'unknown query parameter') };
      }
    }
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

  // Validated consumed keys, memoized by string (pass 29): the
  // pass-19 format check regexed every consumed key on every POST
  // — ~8 ms of serialized queue time per request against a 20k-key
  // set, unauthenticated work that grows with launches (the same
  // amplifier passes 18/26 removed elsewhere). Strings are
  // immutable, so a key that validated once validates forever;
  // malformed keys are never memoized and still fail closed on
  // every request. The memo mirrors the consumed set's own growth.
  const validatedConsumedKeys = new Set();

  // Whole-collection validation verdicts for frozen provider
  // output (pass 29): the reader serves a frozen read-only
  // consumed Set and a frozen launched index, replaced wholesale
  // when state changes, so identity+size is a sound cache key and
  // the production POST path stops paying even the memo-lookup
  // iteration. A frozen collection must not be mutated in place
  // (the reader's cannot be); mutable provider output is never
  // identity-cached and is revalidated every request.
  let consumedVerdict = null; // { set, size, valid }
  let launchedVerdict = null; // { array, length, valid }
  // Merged launched + extraLaunched for the screen (pass 51): a
  // fresh [...launched, ...extraLaunched] per POST would defeat
  // the screen's identity-keyed pair cache and re-skeleton the
  // whole index per request (the pass-19 amplifier). Cache the
  // frozen merge by the launched array's identity — only when
  // that array is frozen, mirroring the verdict caches above; a
  // mutable provider array is re-merged (and re-screened) every
  // request, exactly as it was without extras.
  let mergedLaunchedCache = null; // { source, merged }
  function launchedForScreen(launched) {
    if (extraLaunched.length === 0) return launched;
    if (!Object.isFrozen(launched)) return [...launched, ...extraLaunched];
    if (mergedLaunchedCache && mergedLaunchedCache.source === launched) {
      return mergedLaunchedCache.merged;
    }
    const merged = Object.freeze([...launched, ...extraLaunched]);
    mergedLaunchedCache = { source: launched, merged };
    return merged;
  }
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

  // Persist-outage circuit breaker (pass 54): an entry whose
  // persist failed stays in memory with its signature withheld,
  // and every later POST used to sign + append another entry
  // before discovering the outage again — growing an undurable
  // backlog (each entry burning a launcher's slot) for as long
  // as the disk stayed down, all of it dropped by a restart.
  // Flush the backlog first; if it still cannot be made durable,
  // refuse before proof verification, screening, or signing, so
  // an outage costs no new signatures or slots. Recovery does
  // NOT hard-require this flush: only the matched entry must be
  // durable before its signature is released (again), so a later
  // backlog entry stuck on a down disk cannot strand an
  // already-durable permit. Recovery flushes best-effort (once
  // it has a match) and then persists/checks its own entry.
  async function flushPersistBacklog() {
    if (persistLogEntry === null || persistedLogSeq === null) return true;
    try {
      const persisted = persistedLogSeq();
      if (!Number.isSafeInteger(persisted) || persisted < 0) {
        throw new Error('persistedLogSeq returned a malformed count');
      }
      for (let seq = persisted + 1; seq <= log.length; seq++) {
        await persistLogEntry(log.entryAt(seq - 1));
      }
      if (persisted < log.length && persistedLogSeq() < log.length) {
        throw new Error('persist backlog did not become durable');
      }
      return true;
    } catch {
      return false;
    }
  }

  // Shared POST body shape for /permits and /permits/recover:
  // unknown-field rejection, launch-param validation. Returns
  // { request, params, ownershipDeadline, ownershipSignature }
  // or { error } (a coded reply). Proof verification is the
  // caller's next step and differs only by purpose.
  function parsePermitBody(body) {
    if (body === null || typeof body !== 'object' || Array.isArray(body)) {
      return { error: errorReply('invalid_params', 'body must be a JSON object') };
    }
    for (const field of Object.keys(body)) {
      if (!BODY_FIELDS.has(field)) {
        // Truncate and neutralize the echo: the field name is
        // attacker-controlled and up to the whole body cap;
        // reflecting it verbatim bloats the response and any log
        // that records it (pass 13), and bidi/control characters
        // in it reorder the log line it lands in (pass 34, cf.
        // formatApiError pass 33). The set mirrors the pass-54
        // widened FORBIDDEN_CHARS_RE (permit_request.mjs) /
        // FORBIDDEN_NAME_RE (frontend_core.mjs), tag characters,
        // variation selectors, and annotation anchors included.
        const shown = (field.length > 64 ? field.slice(0, 64) + '…' : field)
          .replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\u{e0000}-\u{e007f}]/gu, '?');
        return { error: errorReply('invalid_params', `unknown field: ${shown}`) };
      }
    }
    // Name/symbol shape before any provider or screening work
    // (pass 34): a missing/non-string name used to fetch chain
    // state and return a 422 screening verdict (empty_skeleton)
    // for what is a malformed request, not a screening decision.
    if (typeof body.name !== 'string' || typeof body.symbol !== 'string') {
      return { error: errorReply('invalid_params', 'name/symbol must be strings') };
    }
    // JSON cannot carry bigint; totalSupply arrives as a decimal string.
    // Cap digits before BigInt() (pass 33): an unauthenticated
    // megabyte of digits converted first (quadratic) and only
    // then failed the supply cap. 78 digits is uint256 width;
    // longer stays a string and validateLaunchParams refuses it.
    let totalSupply = body.totalSupply;
    if (typeof totalSupply === 'string' && totalSupply.length <= 78 &&
        /^[0-9]+$/.test(totalSupply)) {
      totalSupply = BigInt(totalSupply);
    }
    // Pick the launch params explicitly: the ownership-proof
    // fields are API-layer input, not launch params, and must not
    // leak into issuePermit (whose validator refuses unknown
    // fields, pass 33).
    const request = {
      name: body.name,
      symbol: body.symbol,
      totalSupply,
      creator: body.creator,
      launcher: body.launcher,
      metadataHash: body.metadataHash,
    };
    // Validate params before the proof, providers, and screening.
    // Order matters twice: cheap shape/bounds checks run before
    // the ECDSA recovery (unauthenticated work), and a malformed
    // request is a 400, not a screening verdict or a proof
    // failure. issuePermit re-validates inside the signer core;
    // this early pass only fixes error precedence.
    let params;
    try {
      params = validateLaunchParams(request, policy);
    } catch (err) {
      if (err instanceof PermitRequestError) {
        return { error: errorReply('invalid_params', err.message) };
      }
      throw err;
    }
    // Capture once: the deadline is re-checked after awaited
    // provider reads, and a direct caller's getter-backed body
    // must not be able to present one deadline/signature to
    // verification and fresher ones to the re-check or the
    // single-use claim.
    return {
      request,
      params,
      ownershipDeadline: body.ownershipDeadline,
      ownershipSignature: body.ownershipSignature,
    };
  }

  function proofErrorReply(reason, purpose) {
    const what = purpose === 'recover' ? 'permit recovery' : 'permit request';
    const messages = {
      malformed:
        `ownership proof is missing or malformed; sign the ${what} with the launcher wallet`,
      expired: `ownership proof expired; sign the ${what} again`,
      deadline_too_far:
        'ownership proof deadline is too far ahead; sign again (check the device clock)',
      signer_mismatch:
        'ownership proof was not signed by the launcher address',
      already_used:
        'ownership proof already used; sign the permit recovery again',
    };
    return errorReply(
      'ownership_proof_failed',
      messages[reason] ?? messages.malformed,
    );
  }

  // Ownership proof before any provider read or screening: an
  // unauthenticated caller must not be able to make the service
  // fetch chain state, run the name screen, or — the point of
  // the proof — burn the launcher's slot (issuance) or extract a
  // signature (recovery). A broken server clock is a 503, never
  // a 401 against the caller. Returns { proofNow } or { error }.
  function verifyOwnershipProof(parsed, purpose) {
    let proofNow;
    try {
      proofNow = nowSeconds();
    } catch {
      return { error: errorReply('signer_error', 'issuance unavailable; retry later') };
    }
    if (!Number.isSafeInteger(proofNow) || proofNow <= 0) {
      return { error: errorReply('signer_error', 'issuance unavailable; retry later') };
    }
    const proof = verifyPermitOwnershipProof({
      chainId,
      permitAddress: permit,
      params: parsed.params,
      deadline: parsed.ownershipDeadline,
      signature: parsed.ownershipSignature,
      nowSeconds: proofNow,
      purpose,
    });
    if (!proof.ok) return { error: proofErrorReply(proof.reason, purpose) };
    return { proofNow };
  }

  // Re-check the proof deadline on a fresh clock reading after
  // awaited provider/persist work: a slow reader could stretch
  // a proof past its deadline (or a clock rollback could push
  // the deadline outside the acceptance window) between
  // verification and signing. The signature itself does not
  // need re-recovery — only the window moved. Returns { now }
  // or { error }.
  function proofDeadlineRecheck(deadline, purpose) {
    let now;
    try {
      now = nowSeconds();
    } catch {
      return { error: errorReply('signer_error', 'issuance unavailable; retry later') };
    }
    if (!Number.isSafeInteger(now) || now <= 0) {
      return { error: errorReply('signer_error', 'issuance unavailable; retry later') };
    }
    if (deadline < now) return { error: proofErrorReply('expired', purpose) };
    if (deadline > now + OWNERSHIP_PROOF_MAX_WINDOW_SECONDS) {
      return { error: proofErrorReply('deadline_too_far', purpose) };
    }
    return { now };
  }

  // Consumed-key format validation, fail-closed (pass 19): a key
  // in a non-canonical format (checksummed address, wrong
  // separator) never matches consumedKey(), silently freeing
  // live slots — malformed provider output is a 503 upstream,
  // exactly like a throwing provider. Nonce 0 is allowed (pass
  // 23): the signer never issues it, but LaunchPermit accepts
  // any uint256 nonce with a valid signature, so a consumed
  // nonce-0 permit (compromised key — the reader's
  // unmatched-consumption alarm fires for it) is a real consumed
  // key the reader serves; it can never match a live signer
  // permit (nonces start at 1), so accepting it frees no slot.
  // Width capped at the uint256 maximum (78 digits), matching
  // the reader. Chain-id segment canonical too (pass 53):
  // leading zeros / zero / unbounded length never match
  // consumedKey() and were permanently memoized as validated.
  function validateConsumedSet(consumed) {
    const consumedKeyRe = /^[1-9][0-9]{0,15}:0x[0-9a-f]{40}:0x[0-9a-f]{40}:(0|[1-9][0-9]{0,77})$/;
    if (
      consumedVerdict && consumedVerdict.set === consumed &&
      consumedVerdict.size === consumed.size
    ) {
      return consumedVerdict.valid;
    }
    let valid = true;
    for (const key of consumed) {
      if (typeof key !== 'string') {
        valid = false;
        break;
      }
      if (validatedConsumedKeys.has(key)) continue;
      if (!consumedKeyRe.test(key)) {
        valid = false;
        break;
      }
      validatedConsumedKeys.add(key);
    }
    consumedVerdict = Object.isFrozen(consumed)
      ? { set: consumed, size: consumed.size, valid }
      : null;
    return valid;
  }

  // The 201 body, shared by issuance and recovery (recovery
  // returns it verbatim plus recovered:true, so the page parses
  // one shape). `fields` is the log entry (recovery) or the
  // issued permit + its entry merged (issuance).
  function buildPermitBody(fields, params, signature) {
    return {
      permit: {
        launcher: fields.launcher,
        launchParamsHash: fields.launchParamsHash,
        nonce: String(fields.nonce),
        expiry: fields.expiry,
      },
      params: {
        name: params.name,
        symbol: params.symbol,
        totalSupply: String(params.totalSupply),
        creator: params.creator,
        launcher: params.launcher,
        metadataHash: params.metadataHash,
      },
      digest: fields.digest,
      signature,
      logSeq: fields.seq,
      logEntryHash: fields.entryHash,
    };
  }

  // Single-use recovery proofs: hash -> proof deadline. Claimed
  // immediately before signing (after every await), so a proof
  // that never releases a signature — 404, provider/persist
  // 503 — stays usable within its window, while a released one
  // can never extract the signature again. The claim check and
  // set are synchronous, so concurrent direct callers cannot
  // both claim. Entries prune at their deadline (the proof is
  // expired then anyway); the map therefore holds at most one
  // proof-window of recoveries, each already paid for with an
  // ECDSA recovery inside the serialized queue.
  const usedRecoveryProofs = new Map();
  function recoveryProofHash(signature) {
    // Canonicalize the v byte (0/1 vs 27/28 are the same proof
    // in two representations) and case before hashing, so a
    // representation twin cannot replay a claimed proof. The
    // signature is already verified well-formed at this point.
    const lower = signature.toLowerCase();
    const v = lower.slice(-2);
    const canonical = lower.slice(0, -2) +
      (v === '00' ? '1b' : v === '01' ? '1c' : v);
    return bytesToHex(keccak256(hexToBytes(canonical)));
  }
  function pruneUsedRecoveryProofs(now) {
    for (const [hash, until] of usedRecoveryProofs) {
      if (until < now) usedRecoveryProofs.delete(hash);
    }
  }

  // Per-launcher recovery token bucket (see header): burst 5,
  // refill 5/hour. In memory only — a restart resets every
  // bucket, which is acceptable for a rare-path abuse cap (the
  // single-use proof claim above is likewise in memory, and a
  // restart is an operator action, not an attacker lever).
  // Credit is kept in integer units of 1/3600 token so refill
  // arithmetic is exact: capacity 5 tokens = 18000 units, one
  // recovery costs 3600, refill is 5 units/second (5/hour).
  // A token is consumed only when a recovery actually reaches
  // signing (atomically with the proof claim, below): attempts
  // that 404/503 sign nothing, so they cost no token, and a
  // rate-limited attempt burns neither token nor proof. The
  // early peek after proof verification exists only to refuse
  // before the provider read / persist work; the authoritative
  // check is the consume at claim time, so concurrent direct
  // callers cannot all pass the peek and overspend the bucket.
  const RECOVERY_BUCKET_CAPACITY_UNITS = 5 * 3600;
  const RECOVERY_BUCKET_COST_UNITS = 3600;
  const RECOVERY_BUCKET_REFILL_UNITS_PER_SECOND = 5;
  const recoveryBuckets = new Map(); // launcher -> { units, updatedAt }
  function recoveryBucketUnits(launcher, now) {
    const bucket = recoveryBuckets.get(launcher);
    if (!bucket) return RECOVERY_BUCKET_CAPACITY_UNITS;
    // Clock rollback refills nothing and moves nothing: the
    // stored timestamp stands until the clock catches up.
    const elapsed = Math.max(0, now - bucket.updatedAt);
    return Math.min(
      RECOVERY_BUCKET_CAPACITY_UNITS,
      bucket.units + elapsed * RECOVERY_BUCKET_REFILL_UNITS_PER_SECOND,
    );
  }
  function recoveryRateLimited(launcher, now) {
    return recoveryBucketUnits(launcher, now) < RECOVERY_BUCKET_COST_UNITS;
  }
  function consumeRecoveryToken(launcher, now) {
    const units = recoveryBucketUnits(launcher, now);
    if (units < RECOVERY_BUCKET_COST_UNITS) return false;
    // Bound the map: a bucket that has refilled to full is
    // indistinguishable from an absent one, so sweep those
    // before growing past a generous launcher count. Each entry
    // required a live permit + a proven recovery, so this is a
    // slow leak at worst; the sweep keeps it from being one.
    if (!recoveryBuckets.has(launcher) && recoveryBuckets.size >= 4096) {
      for (const [key, bucket] of recoveryBuckets) {
        if (recoveryBucketUnits(key, now) >= RECOVERY_BUCKET_CAPACITY_UNITS) {
          recoveryBuckets.delete(key);
        }
      }
    }
    recoveryBuckets.set(launcher, {
      units: units - RECOVERY_BUCKET_COST_UNITS,
      // Never move the refill clock backwards (see above).
      updatedAt: Math.max(now, recoveryBuckets.get(launcher)?.updatedAt ?? now),
    });
    return true;
  }

  async function handlePostPermits(body) {
    if (!(await flushPersistBacklog())) {
      return errorReply('signer_error', 'issuance unavailable; retry later');
    }
    const parsed = parsePermitBody(body);
    if (parsed.error) return parsed.error;
    const { request, ownershipDeadline } = parsed;
    const verified = verifyOwnershipProof(parsed, 'issue');
    if (verified.error) return verified.error;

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
    // Index loop, not .every (pass 29): .every skips holes in a
    // sparse array, so a holed index passed validation here and
    // only failed later inside screening as a 422 — malformed
    // provider output is a 503, like every other bad shape.
    let launchedValid;
    if (
      launchedVerdict && launchedVerdict.array === launched &&
      launchedVerdict.length === launched.length
    ) {
      launchedValid = launchedVerdict.valid;
    } else {
      launchedValid = true;
      for (let i = 0; i < launched.length; i++) {
        const t = launched[i];
        if (
          t === null || typeof t !== 'object' ||
          !withinCodePointCap(t.name, 256) || !withinCodePointCap(t.symbol, 64)
        ) {
          launchedValid = false;
          break;
        }
      }
      launchedVerdict = Object.isFrozen(launched)
        ? { array: launched, length: launched.length, valid: launchedValid }
        : null;
    }
    const consumedValid = validateConsumedSet(consumed);
    if (!launchedValid || !consumedValid) {
      return errorReply('upstream_unavailable', 'issuance state unavailable; retry later');
    }

    // Bound name/symbol before screening (pass 33): screening
    // skeletons (NFKD + folds) whatever it is given, so a
    // megabyte name paid full normalization unauthenticated
    // before validateLaunchParams could reject it. UTF-16 length
    // > 2*cap proves the code-point cap is exceeded.
    if (
      (typeof request.name === 'string' &&
        request.name.length > policy.maxNameLength * 2) ||
      (typeof request.symbol === 'string' &&
        request.symbol.length > policy.maxSymbolLength * 2)
    ) {
      return errorReply('invalid_params', 'name/symbol exceeds length cap');
    }
    const screen = screenTokenName(request.name, request.symbol, {
      // Previous-stack launches screen as duplicates too (pass 51).
      launched: launchedForScreen(launched),
      extraReserved,
      extraBrands,
    });
    if (!screen.ok) {
      return errorReply('name_screening_failed', 'token name/symbol rejected by screening', {
        reasons: [...screen.reasons],
      });
    }

    try {
      const recheck = proofDeadlineRecheck(ownershipDeadline, 'issue');
      if (recheck.error) return recheck.error;
      const now = recheck.now;
      // Pending-permit reservation (pass 19): same screened pair,
      // and either consumed (token exists; index may lag) or not
      // yet past expiry + finality grace. Cross-namespace
      // (pass 51): the log is shared across rotations by design
      // (daily cap, public history), so an old stack's pending
      // permit still promises its pair — the previous namespace
      // filter let the rotated stack issue a copycat pair while
      // the old permit was live or its launch still finalizing.
      // The consumed check keys on the entry's own namespace, so
      // an old-stack consumption the reader still reports reserves
      // permanently, exactly like a same-stack one.
      const candidatePair = namePairHash(request.name, request.symbol);
      const requester =
        typeof request.launcher === 'string' ? request.launcher.toLowerCase() : null;
      const reservedPair = pairBucket(candidatePair).some((e) => {
        // Pass 52: a cross-namespace entry reserves PERMANENTLY.
        // The production reader only watches the current stack,
        // so an old-stack consumption is never reported here and
        // extraLaunched is a rotation-time snapshot: a permit
        // live at rotation that launched afterwards on the old
        // stack freed its pair after expiry+grace and the new
        // stack re-issued it. Fail closed — the cost is that a
        // pair once permitted on any stack sharing this log can
        // never be re-permitted (documented in the runbook).
        if (e.chainId !== chainId ||
            e.permitAddress !== permitAddress.toLowerCase()) return true;
        const isConsumed = consumed.has(
          consumedKey(e.chainId, e.permitAddress, e.launcher, e.nonce),
        );
        // The requester's own live permit is not a name reservation
        // against themselves: the live-slot policy below answers
        // 409 for it, as before pass 19. Their consumed or expired
        // permits still reserve (token exists / may be finalizing).
        // Expiry is inclusive on chain (pass 52/53): at
        // now == expiry the permit is still live, so the
        // requester gets 409 live_permit_exists, not 422.
        if (e.launcher === requester && !isConsumed && e.expiry >= now) return false;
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
      return reply(201, buildPermitBody(
        {
          launcher: issued.permit.launcher,
          launchParamsHash: issued.permit.launchParamsHash,
          nonce: issued.permit.nonce,
          expiry: issued.permit.expiry,
          digest: issued.digest,
          seq: issued.logEntry.seq,
          entryHash: issued.logEntry.entryHash,
        },
        issued.params,
        issued.signature,
      ));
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

  // Lost-201 recovery (see header). Re-signs the stored digest
  // of the caller's one live permit for exactly these params;
  // appends nothing and moves no quota. Screening and the
  // launched index are deliberately not consulted — the permit
  // passed screening at issuance, and an index outage must not
  // strand it — but the consumed set is read fail-closed, so a
  // consumed permit is never re-delivered.
  async function handlePostRecover(body) {
    // No hard persist-backlog flush here (unlike issuance):
    // only the matched entry's durability gates release, checked
    // below once there is a match. Refusing up front on a later
    // entry's stuck persist stranded already-durable permits.
    const parsed = parsePermitBody(body);
    if (parsed.error) return parsed.error;
    const { params, ownershipDeadline, ownershipSignature } = parsed;
    const verified = verifyOwnershipProof(parsed, 'recover');
    if (verified.error) return verified.error;
    // Rate-limit peek, keyed on the proven launcher and only
    // after the proof verifies: an unproven caller can neither
    // probe nor drain another address's bucket, and a limited
    // owner is refused before the provider read, persist work,
    // or signing — with the proof unburned, so it may be reused
    // once a token refills. The token itself is consumed at
    // claim time below, only if signing is actually reached.
    if (recoveryRateLimited(params.launcher, verified.proofNow)) {
      return errorReply(
        'rate_limited',
        'permit recovery rate limit exceeded; retry later',
      );
    }

    let consumed;
    try {
      consumed = await getConsumed();
    } catch {
      return errorReply(
        'upstream_unavailable',
        'issuance state unavailable; retry later',
      );
    }
    if (!(consumed instanceof Set) || !validateConsumedSet(consumed)) {
      return errorReply('upstream_unavailable', 'issuance state unavailable; retry later');
    }
    // Deadline re-check after the awaited provider read, on the
    // same clock reading that decides permit liveness below.
    const recheck = proofDeadlineRecheck(ownershipDeadline, 'recover');
    if (recheck.error) return recheck.error;
    const now = recheck.now;

    // Select from the launcher's own entries: this namespace
    // only (a previous stack's permit is dead by contract
    // binding and must not be re-signed), recomputed params
    // hash (the proof binds the params, so this is also the
    // ownership binding), expiry inclusive (on chain the permit
    // is live at now == expiry), and not consumed.
    let matches;
    try {
      const paramsHash = launchParamsHash(params, policy);
      matches = log.entriesForLauncher(params.launcher).filter((e) =>
        e.chainId === chainId &&
        e.permitAddress === permit &&
        e.launchParamsHash === paramsHash &&
        Number.isSafeInteger(e.expiry) && e.expiry >= now &&
        !consumed.has(consumedKey(e.chainId, e.permitAddress, e.launcher, e.nonce)));
    } catch {
      return errorReply('signer_error', 'issuance unavailable; retry later');
    }
    if (matches.length === 0) {
      // One generic answer for wrong params / expired / consumed
      // / other namespace: distinguishing them would make this
      // an oracle for permit state the caller has not proven.
      return errorReply(
        'permit_not_recoverable',
        'no recoverable permit for these parameters',
      );
    }
    if (matches.length > 1) {
      // Issuance cannot produce two live permits for one
      // launcher, let alone one params hash; a log claiming
      // otherwise is inconsistent — refuse rather than guess
      // which signature to release.
      return errorReply('signer_error', 'issuance unavailable; retry later');
    }
    const entry = matches[0];

    // Recompute the digest from the entry's own fields and
    // require the stored digest to match before signing
    // anything: recovery must never become a sign-this-digest
    // oracle for a tampered or mis-indexed entry. Entry shape
    // is validated to the same fields the reply carries.
    let digest;
    try {
      if (
        entry.launcher !== params.launcher ||
        !Number.isSafeInteger(entry.seq) || entry.seq <= 0 ||
        typeof entry.nonce !== 'string' ||
        !/^[1-9][0-9]{0,77}$/.test(entry.nonce) ||
        typeof entry.entryHash !== 'string' ||
        !/^0x[0-9a-f]{64}$/.test(entry.entryHash) ||
        typeof entry.digest !== 'string' ||
        !/^0x[0-9a-f]{64}$/.test(entry.digest)
      ) {
        throw new Error('malformed log entry');
      }
      digest = permitDigest({
        chainId: entry.chainId,
        permitAddress: entry.permitAddress,
        launcher: entry.launcher,
        paramsHash: entry.launchParamsHash,
        nonce: BigInt(entry.nonce),
        expiry: entry.expiry,
      });
    } catch {
      return errorReply('signer_error', 'issuance unavailable; retry later');
    }
    if (digest !== entry.digest) {
      return errorReply('signer_error', 'issuance unavailable; retry later');
    }

    // Write-before-release, again, scoped to THIS entry: it
    // must be durable before its signature leaves, but a later
    // entry stuck in the persist backlog must not strand it.
    // The backlog flush is best-effort here (it clears the
    // stuck entry sooner when the disk is back; its failure is
    // ignored), then the explicit persist is the store's
    // idempotent re-persist for an already-durable entry —
    // which is also what retries a pending directory sync, so
    // a throw here still withholds the signature exactly as
    // issuance does — and the persisted-seq check proves the
    // matched entry itself is inside the durable prefix even
    // if a persist implementation silently no-ops.
    if (persistLogEntry) {
      await flushPersistBacklog();
      try {
        await persistLogEntry(entry);
        const persisted = persistedLogSeq();
        if (!Number.isSafeInteger(persisted) || persisted < entry.seq) {
          throw new Error('matched entry is not durably persisted');
        }
      } catch {
        return errorReply('signer_error', 'issuance unavailable; retry later');
      }
    }

    // Re-read the consumed set after the persist await (pass
    // 59): the match above was selected against a snapshot taken
    // before the backlog flush / persist, and a launch landing
    // (and finalizing into the reader) during that await
    // consumed the permit — re-delivering its signature would
    // hand back a spent permit the first read said was live.
    // The re-read is the last await before the claim below, and
    // the window checks run after it, so nothing awaited sits
    // between this snapshot, the checks, and the claim. A
    // throwing/malformed re-read is the same fail-closed 503 as
    // the first read, with the proof still unburned; a permit
    // now consumed gets the same generic 404 as one consumed
    // before selection (no oracle for when it flipped).
    let consumedNow;
    try {
      consumedNow = await getConsumed();
    } catch {
      return errorReply(
        'upstream_unavailable',
        'issuance state unavailable; retry later',
      );
    }
    if (!(consumedNow instanceof Set) || !validateConsumedSet(consumedNow)) {
      return errorReply('upstream_unavailable', 'issuance state unavailable; retry later');
    }
    if (
      consumedNow.has(
        consumedKey(entry.chainId, entry.permitAddress, entry.launcher, entry.nonce),
      )
    ) {
      return errorReply(
        'permit_not_recoverable',
        'no recoverable permit for these parameters',
      );
    }

    // Final window checks after the persist await and the
    // consumed re-read: the proof may have lapsed, and the
    // permit itself may have expired, while durability was
    // being confirmed.
    const finalRecheck = proofDeadlineRecheck(ownershipDeadline, 'recover');
    if (finalRecheck.error) return finalRecheck.error;
    if (entry.expiry < finalRecheck.now) {
      return errorReply(
        'permit_not_recoverable',
        'no recoverable permit for these parameters',
      );
    }

    // Claim the proof single-use and consume the rate-limit
    // token immediately before signing, in one synchronous
    // step (no await between the checks and the writes, so
    // concurrent direct callers cannot both pass): from here
    // the signature is released at most once for this proof.
    // Order matters: an already-used proof is refused without
    // consuming a token (replaying a captured proof must not
    // drain the owner's bucket), and a rate-limited attempt is
    // refused without claiming the proof (it stays usable once
    // a token refills). The authoritative bucket check is this
    // consume, not the early peek.
    pruneUsedRecoveryProofs(finalRecheck.now);
    const proofHash = recoveryProofHash(ownershipSignature);
    if (usedRecoveryProofs.has(proofHash)) {
      return proofErrorReply('already_used', 'recover');
    }
    if (!consumeRecoveryToken(params.launcher, finalRecheck.now)) {
      return errorReply(
        'rate_limited',
        'permit recovery rate limit exceeded; retry later',
      );
    }
    usedRecoveryProofs.set(proofHash, ownershipDeadline);
    let signature;
    try {
      signature = sign(hexToBytes(entry.digest));
    } catch {
      return errorReply('signer_error', 'issuance unavailable; retry later');
    }
    // Exact ML-DSA-65 size, same as issuance: a short/garbled
    // signature can never verify on chain.
    if (typeof signature !== 'string' || !/^0x[0-9a-fA-F]{6618}$/.test(signature)) {
      return errorReply('signer_error', 'issuance unavailable; retry later');
    }
    return reply(200, {
      ...buildPermitBody(entry, params, signature.toLowerCase()),
      recovered: true,
    });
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
    // Mirrors the pass-54 widened forbidden set (permit_request
    // FORBIDDEN_CHARS_RE / frontend_core FORBIDDEN_NAME_RE):
    // serving a name the page decoder refuses made the whole
    // listing unreadable instead of this 503.
    const displayForbidden =
      /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\u{e0000}-\u{e007f}]/u;
    // Index loop, not .every (pass 29): a sparse index's holes
    // were skipped by .every and then served as null entries by
    // the .map below — a 200 listing the frontend rejects
    // wholesale instead of the malformed-index 503. Name/symbol
    // caps check UTF-16 length before spreading (withinCodePointCap).
    // Pass 34: mirror the pass-33 frontend decoder exactly — zero
    // token/creator/hash fields, padded or lone-surrogate
    // name/symbol, and duplicate token/paramsHash within the page
    // were still served with 200 and then rejected wholesale by
    // the page instead of the diagnosable malformed-index 503.
    // (Cross-page duplicates stay the frontend's check; detecting
    // them here would reintroduce the O(index) scan pagination
    // exists to remove.)
    const ZERO_ADDR = '0x' + '00'.repeat(20);
    const ZERO_HASH = '0x' + '00'.repeat(32);
    const seenTokens = new Set();
    const seenParams = new Set();
    let valid = true;
    for (let i = 0; i < slice.length; i++) {
      const t = slice[i];
      if (
        t === null ||
        typeof t !== 'object' ||
        !withinCodePointCap(t.name, 256) ||
        displayForbidden.test(t.name) ||
        t.name !== t.name.trim() ||
        hasLoneSurrogate(t.name) ||
        !withinCodePointCap(t.symbol, 64) ||
        displayForbidden.test(t.symbol) ||
        t.symbol !== t.symbol.trim() ||
        hasLoneSurrogate(t.symbol) ||
        !isAddr(t.token) || t.token.toLowerCase() === ZERO_ADDR ||
        !isAddr(t.creator) || t.creator.toLowerCase() === ZERO_ADDR ||
        !isHash(t.launchParamsHash) ||
        t.launchParamsHash.toLowerCase() === ZERO_HASH ||
        !isDecimal(t.nonce, 78) ||
        !isDecimal(t.blockNumber, 20) ||
        !isHash(t.transactionHash) ||
        t.transactionHash.toLowerCase() === ZERO_HASH ||
        seenTokens.has(t.token.toLowerCase()) ||
        seenParams.has(t.launchParamsHash.toLowerCase())
      ) {
        valid = false;
        break;
      }
      seenTokens.add(t.token.toLowerCase());
      seenParams.add(t.launchParamsHash.toLowerCase());
    }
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

  async function handle(request = {}) {
    // Coded replies only (pass 40): malformed provider output on
    // the POST path (a launched-index entry whose name getter
    // throws, a consumed Set whose iterator throws) escaped
    // handle() as a raw exception, while GET /tokens mapped the
    // same shapes to the malformed-index 503 (pass 26). The HTTP
    // adapter's last-resort guard caught it, but direct callers
    // got no { status, json } at all. Anything not already mapped
    // inside is the same fail-closed 503.
    try {
      return await handleInner(request);
    } catch {
      return errorReply('upstream_unavailable', 'issuance state unavailable; retry later');
    }
  }

  async function handleInner(request = {}) {
    // Null request (pass 34): destructuring threw a raw TypeError
    // out of handle() instead of the coded reply every other bad
    // shape gets. It is simply not a route.
    const { method, path, body, query } = request ?? {};
    const rawPath = String(path ?? '');
    const qIndex = rawPath.indexOf('?');
    const route = qIndex === -1 ? rawPath : rawPath.slice(0, qIndex);
    // A query embedded in the path and one passed separately are
    // the same input twice (pass 40): the embedded half used to
    // be silently dropped, so a direct caller passing
    // path '/permits?dryRun=1' issued a real permit. One source
    // only; the HTTP adapter always splits them apart itself.
    const embeddedQuery = qIndex === -1 ? undefined : rawPath.slice(qIndex + 1);
    const queryPresent =
      query !== undefined && query !== null && query !== '' &&
      !(query instanceof URLSearchParams && query.size === 0);
    if (embeddedQuery && queryPresent) {
      return errorReply('invalid_params', 'query must not be supplied twice');
    }
    const effectiveQuery = queryPresent ? query : embeddedQuery;
    if (method === 'GET' && route === '/health') {
      // Health stays liveness (pass 32): unreadable persist/log
      // state reports logEntries 0 / logValid false here instead
      // of throwing (pass 34 — a throwing persistedLogSeq escaped
      // handle() entirely) or flipping to 503 and restart-looping
      // a fail-closed service. The log endpoint below 503s.
      let logEntries = 0;
      let valid = false;
      try { logEntries = publicLogCount(); } catch { /* reported as 0 */ }
      try { valid = logValid(); } catch { /* reported as false */ }
      return reply(200, {
        ok: true,
        chainId,
        permitAddress: permit,
        logEntries,
        logValid: valid,
        authorityPkConfigured: authorityPkHex !== null,
        ownershipProofRequired: true,
      });
    }
    if (method === 'GET' && route === '/permits/log') {
      try {
        return handleGetLog(effectiveQuery);
      } catch {
        return errorReply('upstream_unavailable', 'issuance log unavailable; retry later');
      }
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
      try {
        return await handleGetTokens(effectiveQuery);
      } catch {
        // Malformed provider output (e.g. a throwing getter on an
        // index entry) is the malformed-index 503, not an escape.
        return errorReply('upstream_unavailable', 'token index unavailable; retry later');
      }
    }
    if (method === 'POST' && (route === '/permits' || route === '/permits/recover')) {
      // No query parameters exist on issuance (pass 40): they
      // were silently ignored, so `POST /permits?dryRun=1`
      // issued a real permit and burned the caller's slot for
      // what read as a rehearsal. Refuse instead of guessing
      // which parameters a proxy/audit layer might honor.
      // Recovery takes the same body and the same refusal.
      if (
        effectiveQuery !== undefined && effectiveQuery !== null &&
        effectiveQuery !== '' &&
        !(effectiveQuery instanceof URLSearchParams && effectiveQuery.size === 0)
      ) {
        return errorReply(
          'invalid_params', `query parameters are not accepted on POST ${route}`);
      }
      return route === '/permits' ? handlePostPermits(body) : handlePostRecover(body);
    }
    if (
      route === '/permits' ||
      route === '/permits/recover' ||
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
