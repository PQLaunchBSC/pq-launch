// Reader polling daemon (item 2): RPC wiring for the two pure cores.
//
// consumed_nonce_reader.mjs and launched_token_index.mjs are pure
// decode/reconcile/index functions; this module is the process-side
// wiring docs/CONSUMED_NONCE_READER.md specifies, feeding
// createPermitService's required getConsumed/getLaunched:
//
//   eth_blockNumber (every provider) -> finalized head (head - N)
//     -> finalized-hash agreement across providers
//     -> on-chain wiring cross-check at the finalized block
//        (launchpad.permitContract, permit.consumer,
//        permit.authorityPkHash; every poll, provider-agreed)
//     -> bounded eth_getLogs ranges from the persisted checkpoint
//        (PermitConsumed on the permit contract, Launched on the
//        launchpad), strict-decoded by the cores
//     -> eth_call name()/symbol() for newly launched tokens
//     -> reconcile both event streams against the issuance log
//        (compromise alarms via onAlert, at-least-once delivery)
//     -> re-verify the finalized head (pass 51: same height must
//        still carry the hash the poll started from)
//     -> persist state atomically, only then expose it
//
// Fail-closed rules, deliberate:
// - getConsumed/getLaunched throw until a finalized scan has
//   completed, and again once the last scan OR the finalized block
//   it scanned is older than the staleness bound
//   (evaluateFreshness, pass 20: providers stuck on an old head
//   answer every poll, so scan age alone never trips) — the API
//   maps that to 503 upstream_unavailable instead of guessing
//   chain state. The bound must exceed the confirmation lag.
// - The two gates split on token metadata (pass 59): a metadata
//   fetch or launched-index build failure after reconciliation
//   no longer discards the poll. The scan commits (checkpoint,
//   consumed events, alert keys) and consumed freshness keeps
//   refreshing, so lost-201 recovery — which reads only the
//   consumed set — is not stranded by one token whose
//   name()/symbol() reverts, disagrees across providers, or
//   exceeds the index caps. The launched index is marked
//   incomplete instead: getLaunched throws while incomplete, so
//   issuance (which reads the index for the copycat screen) and
//   GET /tokens stay 503 until a later poll fills the missing
//   metadata (only missing tokens are retried) or a reorg drops
//   the offending token. Wiring mismatch, provider disagreement
//   on logs/heads/wiring, and reconciliation failure still fail
//   the poll and block both gates: those impeach the consumed
//   set itself, not just the screening index.
// - Providers disagreeing on the finalized head hash, a chain-id
//   mismatch, or a checkpoint reorg deeper than the stored
//   checkpoint history pause issuance immediately (freshness gate
//   cleared), not just by ageing out.
// - The configured addresses/hash are cross-checked against the
//   chain itself every poll: launchpad.permitContract() must be
//   the permit contract, permit.consumer() must be the launchpad
//   (zero = setConsumer never ran), and permit.authorityPkHash()
//   must be the configured authority hash. Config alone cannot
//   prove this — a typo'd-but-checksummed address pair, a stale
//   pre-rotation stack, or an unwired consumer would otherwise
//   scan happily while every permit it issues is rejected (or
//   screened against the wrong launch history). A mismatch (or a
//   malformed/non-zero-padded return word) clears freshness,
//   alerts once per episode, and fails the poll.
// - With more than one provider, agreement covers the actual
//   eth_getLogs results, name()/symbol() returns, and every block
//   hash the daemon trusts (checkpoint, reorg walk-back, event
//   placement, new checkpoint; pass 30), not just the finalized
//   head hash: a primary that omits a launch (copycat screen
//   bypass), invents a consumption, or lies about an old block
//   hash to suppress reorg detection disagrees with the others
//   and the poll fails. A single provider remains a recorded
//   trust assumption; even then logs must lie inside the
//   requested range and carry the canonical block hash.
// - State (checkpoint block+hash, decoded events, token metadata,
//   fired-alert keys) is written temp-then-rename + fsync before
//   the in-memory copy advances; a persist failure leaves the old
//   checkpoint in place and the range is simply re-scanned.
// - Catch-up is chunked (pass 31): a poll scans at most
//   catchUpChunkBlocks past its starting checkpoint, then commits
//   that progress durably and returns with status().catchingUp set
//   (start() re-polls immediately instead of waiting the interval).
//   A partial commit NEVER opens the freshness gate — freshness
//   state is cleared, not refreshed — so a partial consumed set is
//   never served as complete. Full reconciliation still runs on
//   the completing poll, but events scanned by a chunk are also
//   reconciled incrementally on that partial commit (pass 32): the
//   issuance log is a complete local record, so an event with no
//   matching entry is unmatched no matter what later chunks hold,
//   and waiting for completion meant a catch-up stalled on a
//   provider error also stalled the compromise alarm for an event
//   already committed. Before this, initial catch-up was one unbounded
//   poll: a restart (or one provider error) mid-scan discarded
//   every range scanned so far and rescanned from startBlock.
// - A corrupt or foreign-namespace state file refuses to open.
//   Restarting never re-fires an alert and never rescans from
//   genesis: startBlock (deploy block) is required up front.
//
// Reorg handling: the last 128 poll checkpoints (block+hash) are
// kept. If the checkpoint hash no longer matches the canonical
// chain, walk back to the newest stored checkpoint that still
// matches, drop events above it (alarms already fired stay fired —
// append-only), and rescan forward. No matching ancestor means a
// reorg deeper than finalized history: pause and alert; an operator
// resets the state file to rescan from startBlock.
//
// No key material. RPC clients are injected functions
// (method, params) -> Promise<result>; createJsonRpcClient below is
// the zero-dependency HTTP one. Alert delivery is the caller's
// onAlert (channel still CC's call), sync or async; it is awaited
// but time-bounded (alertTimeoutMs, pass 25), so a hung handler
// delays one poll instead of wedging the daemon forever; a
// timeout counts as undelivered and retries next poll. Delivery
// is at-least-once: an alert's dedupe key is
// recorded only after onAlert succeeds, so a throwing/rejecting
// handler (recorded in status, never crashes the poll loop) or a
// crash between delivery and persist retries on the next poll
// instead of losing a compromise alarm forever; duplicates are
// possible, loss is not. With no onAlert configured nothing is
// marked delivered, so historical alarms still fire once a handler
// is wired and the daemon restarts.

import {
  constants as fsConstants,
  fsyncSync,
  fstatSync,
  openSync,
  closeSync,
  readSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname } from 'node:path';

import {
  PERMIT_CONSUMED_TOPIC0,
  decodePermitConsumedLog,
  evaluateFreshness,
  finalizedThrough,
  nextScanRange,
  reconcileConsumedEvents,
} from './consumed_nonce_reader.mjs';
import {
  LAUNCHED_TOPIC0,
  NAME_SELECTOR,
  SYMBOL_SELECTOR,
  buildLaunchedIndex,
  decodeAbiString,
  decodeLaunchedLog,
  reconcileLaunchedEvents,
} from './launched_token_index.mjs';
import { consumedKey } from './permit_signer.mjs';
import { hasDuplicateObjectKeys } from './json_strict.mjs';
import { keccak256, bytesToHex } from './keccak.mjs';

// eth_call selectors for the on-chain wiring cross-check,
// computed from the canonical signatures like NAME_SELECTOR so a
// signature change cannot silently desync the call (pinned
// against `cast sig` in the tests).
const selector = (sig) => bytesToHex(keccak256(new TextEncoder().encode(sig))).slice(0, 10);
export const PERMIT_CONTRACT_SELECTOR = selector('permitContract()');
export const CONSUMER_SELECTOR = selector('consumer()');
export const AUTHORITY_PK_HASH_SELECTOR = selector('authorityPkHash()');

/// Read-only Set for the consumed-key snapshot (pass 29).
/// getConsumed used to build a fresh Set (map + copy over every
/// consumed event) on every call — O(consumed) work inside every
/// POST /permits, growing with launches. The snapshot is now
/// cached by state identity like the launched index, and sharing
/// one instance across callers is safe only if nobody can mutate
/// it: a caller deleting a key would free a live permit slot.
/// Object.freeze does not stop Set mutation, so add/delete/clear
/// throw. Population bypasses the overridden add (the Set
/// constructor would call it) via Set.prototype.add.
class ReadOnlySet extends Set {
  constructor(values) {
    super();
    for (const value of values) Set.prototype.add.call(this, value);
    Object.freeze(this);
  }
  add() {
    throw new TypeError('consumed set is read-only');
  }
  delete() {
    throw new TypeError('consumed set is read-only');
  }
  clear() {
    throw new TypeError('consumed set is read-only');
  }
}

export const READER_STATE_FORMAT = 'pqlaunch-reader-state';
// v2: state records startBlock and loadState validates every event
// field (pass 11). A v1 file refuses to open; the operator deletes
// it and the daemon rescans from startBlock — safe pre-mainnet,
// and silently adopting a v1 file would keep the holes v2 closes.
// Pass 59 deliberately does NOT bump to v3 for incomplete-metadata
// state: the persisted shape is unchanged (metadata is a subset of
// the launched set), a pre-pass-59 loader already refuses such a
// file explicitly (its metadata-coverage check), and a complete
// state file downgrades cleanly. Bumping would instead refuse
// every existing v2 file and force a full rescan for no gain.
export const READER_STATE_VERSION = 2;
// Proposed in docs/CONSUMED_NONCE_READER.md, CC to confirm; both are
// constructor parameters, these are only the defaults.
export const DEFAULT_CONFIRMATIONS = 15;
export const DEFAULT_STALENESS_BOUND_MS = 5 * 60 * 1000;
// Blocks scanned per poll before a partial catch-up commit
// (pass 31). At the default 2,000-block eth_getLogs range this is
// ten ranges per provider per poll — a bounded unit of work whose
// progress survives a restart, while normal polls (a few new
// finalized blocks per interval) never notice the cap.
export const DEFAULT_CATCH_UP_CHUNK_BLOCKS = 20_000;
const MAX_CHECKPOINT_HISTORY = 128;
// Mid-poll alert dedupe keys are per-episode (pass 30): recorded
// while a condition persists, pruned by the next successful poll
// so a later episode alerts again instead of being deduped away
// forever (or, with the old volatile keys, re-alerting per poll).
const MID_POLL_ALERT_PREFIXES = [
  'provider_chain_mismatch:',
  'provider_disagreement:',
  'provider_log_disagreement:',
  'provider_metadata_disagreement:',
  'provider_block_disagreement:',
  'provider_wiring_disagreement:',
  'wiring_mismatch:',
  'checkpoint_reorg_unrecoverable:',
  // Walk-back alerts (pass 54): keyed per orphaned checkpoint,
  // pruned by the next complete poll like the other mid-poll
  // keys, and listed here so an undelivered one persists in
  // pendingAlerts across a restart instead of being refused by
  // the loader.
  'checkpoint_reorg_walkback:',
];

export class ReaderDaemonError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ReaderDaemonError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new ReaderDaemonError(code, message);
}

/// Flatten provider-controlled text before it lands in an error
/// message (pass 48): the message is length-capped (pass 15) but
/// kept its newlines, so a hostile/misconfigured endpoint could
/// forge operator log lines (`\n[pqlaunch] ALERT {...}`) in the
/// poll-failure log and status().lastError. Control characters
/// become spaces; the text stays readable, one line only.
function oneLine(text) {
  return String(text).replace(/[\u0000-\u001f\u007f]/g, ' ');
}

const HEX_ADDR = /^0x[0-9a-fA-F]{40}$/;
const HEX32 = /^0x[0-9a-fA-F]{64}$/;

function normalizeAddress(value, field) {
  if (typeof value !== 'string' || !HEX_ADDR.test(value) || BigInt(value) === 0n) {
    fail('invalid_params', `${field} must be a non-zero 20-byte hex address`);
  }
  return value.toLowerCase();
}

function parseQuantity(value, field) {
  // Cap hex width before BigInt() (pass 23): chain id, block
  // number, and timestamp all fit uint256 with room to spare; an
  // unbounded quantity string inside the response cap is
  // still a BigInt-parsing CPU sink.
  if (typeof value === 'string' && value.length <= 66 &&
      /^0x[0-9a-fA-F]+$/.test(value)) {
    const parsed = BigInt(value);
    // Value cap, not just width (pass 28): every quantity parsed
    // here (chain id, block number, timestamp) fits uint64, but a
    // provider head near 2^256 was accepted, persisted as a
    // checkpoint decimal wider than the loader's 20-digit cap, and
    // bricked the daemon on restart. Refuse it at the source.
    if (parsed <= (1n << 64n) - 1n) return parsed;
  }
  // Never echo the provider's value verbatim (pass 30): it can be
  // megabytes inside the response cap, and this message lands in
  // status().lastError and the operator log every poll — a hostile
  // endpoint turned one malformed quantity into unbounded log and
  // status amplification. Type + length identify the fault.
  const shape = typeof value === 'string' ? `string of length ${value.length}` : typeof value;
  fail('rpc_error', `${field} must be a 0x-hex quantity, got ${shape}`);
}

/// Unknown factory options are operator typos (pass 29 fixed the
/// API/HTTP/service factories; pass 30 extends it here): a
/// misspelled `getLogEntry` silently disabled compromise alarms,
/// `statepath` silently made the daemon in-memory-only, and
/// `alertTimeoutMS` silently kept the default bound.
function rejectUnknownOptions(options, allowed, factory) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError(`${factory} options must be an object`);
  }
  for (const key of Object.keys(options)) {
    if (!allowed.has(key)) throw new TypeError(`unknown ${factory} option: ${key}`);
  }
}

const toHex = (n) => '0x' + n.toString(16);

// Largest legitimate response is an eth_getLogs range (2,000 blocks
// of launches/consumptions, well under a few MiB of JSON). Cap the
// streamed body so a hostile/misconfigured endpoint cannot OOM the
// daemon with an unbounded response (pass 15, cf. pass 14 fetch cap
// in the page); the strict decoders only run after a full parse.
// Pass 40: 32 MiB still admitted ~10M tiny malformed log objects
// (`{},` is 3 bytes), whose JSON.parse alone could OOM the process
// before any decoder ran. 8 MiB bounds that amplification 4x, and
// a legitimately dense range is not bricked by the smaller cap:
// getLogs halves the range on the too-large error and rescans.
// The per-range log-count cap below bounds the parsed side.
const RPC_MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
// Logs accepted from one eth_getLogs range before halving (pass
// 40). A launch costs ~7.4M gas and a bare consume ~1.37M
// (measured, PROGRESS.md), so even a 100M-gas block holds at most
// ~75 launches / ~730 consumptions; 10,000 in one range is
// already far past legitimate density, and a single block over
// the cap is endpoint corruption, not a range-size problem.
// Without a count cap, a response inside the byte cap could still
// carry millions of entries into canonical comparison (sort +
// join per provider) and the decoders.
export const MAX_LOGS_PER_RANGE = 10_000;

/// Zero-dependency JSON-RPC client: returns async (method, params).
/// Validates the envelope; RPC errors and HTTP failures throw with
/// the provider's message (operator-facing only, never served).
export function createJsonRpcClient(url, options = {}) {
  rejectUnknownOptions(options, new Set(['fetchImpl', 'timeoutMs']), 'createJsonRpcClient');
  const { fetchImpl = fetch, timeoutMs = 15_000 } = options;
  if (typeof fetchImpl !== 'function') {
    throw new TypeError('fetchImpl must be a function');
  }
  if (typeof url !== 'string' || !/^https?:\/\//.test(url)) {
    throw new TypeError('url must be an http(s) JSON-RPC endpoint');
  }
  // AbortSignal.timeout throws a bare RangeError past 2^31-1 and
  // fires immediately at <= 0 (pass 25, same class as pass 17's
  // timer bounds): validate here, not only in the daemon wrapper.
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2 ** 31 - 1) {
    throw new TypeError('timeoutMs must be positive and within setTimeout range');
  }
  let nextId = 1;
  return async function rpc(method, params) {
    const id = nextId++;
    let res;
    try {
      res = await fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
        signal: AbortSignal.timeout(timeoutMs),
        // A provider must not bounce the daemon (with its request
        // body) onto another origin, e.g. an internal service.
        redirect: 'error',
      });
    } catch (err) {
      // Timeout/abort is its own code (pass 54): getLogs treats
      // rpc_timeout as "slow provider, do not halve the range",
      // but the client's own AbortSignal.timeout rejection was
      // mapped to rpc_error here, so a slow provider triggered
      // range halving (more timed-out calls) exactly as if it
      // had rejected the range size.
      if (err?.name === 'TimeoutError' || err?.name === 'AbortError') {
        fail('rpc_timeout', `${method} timed out after ${timeoutMs}ms`);
      }
      fail('rpc_error', `${method} request failed: ${oneLine(err?.message ?? err).slice(0, 500)}`);
    }
    if (!res.ok) {
      // Release the socket (pass 25): an unread error body pins
      // its connection until GC, and a failing provider is polled
      // every interval.
      await res.body?.cancel().catch(() => {});
      fail('rpc_error', `${method} HTTP ${res.status}`);
    }
    let payload;
    try {
      const reader = res.body?.getReader();
      if (!reader) fail('rpc_error', `${method} returned no response body`);
      const chunks = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > RPC_MAX_RESPONSE_BYTES) {
          await reader.cancel();
          fail('rpc_error', `${method} response too large (> ${RPC_MAX_RESPONSE_BYTES} bytes)`);
        }
        chunks.push(value);
      }
      const buf = new Uint8Array(total);
      let at = 0;
      for (const c of chunks) { buf.set(c, at); at += c.length; }
      payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buf));
    } catch (err) {
      if (err instanceof ReaderDaemonError) throw err;
      // A timeout mid-body is still a timeout (pass 54), not a
      // malformed response: same range-halving hazard as above.
      if (err?.name === 'TimeoutError' || err?.name === 'AbortError') {
        fail('rpc_timeout', `${method} timed out after ${timeoutMs}ms`);
      }
      fail('rpc_error', `${method} returned non-JSON`);
    }
    if (
      payload === null || typeof payload !== 'object' || Array.isArray(payload) ||
      payload.id !== id ||
      (payload.jsonrpc !== undefined && payload.jsonrpc !== '2.0')
    ) {
      fail('rpc_error', `${method} returned a mismatched response envelope`);
    }
    if (payload.error) {
      // Provider-controlled text: cap it before it lands in logs /
      // status, flatten it to one line (pass 48), and never
      // stringify a non-string message verbatim.
      const raw = payload.error.message;
      const message = typeof raw === 'string' ? oneLine(raw).slice(0, 500) : 'unknown';
      fail('rpc_error', `${method} RPC error: ${message}`);
    }
    if (!('result' in payload)) fail('rpc_error', `${method} returned no result`);
    if (method === 'eth_getLogs' && Array.isArray(payload.result) &&
        payload.result.length > MAX_LOGS_PER_RANGE) {
      // Same halving path as an oversized body: getLogs retries a
      // smaller range, so a dense-but-legit range still scans.
      fail(
        'rpc_error',
        `eth_getLogs returned ${payload.result.length} logs (> ${MAX_LOGS_PER_RANGE} per range)`,
      );
    }
    return payload.result;
  };
}

function emptyState(chainId, permitAddress, launchpadAddress, startBlock) {
  return {
    format: READER_STATE_FORMAT,
    version: READER_STATE_VERSION,
    chainId,
    permitAddress,
    launchpadAddress,
    startBlock: startBlock.toString(),
    checkpoints: [], // [{ block: string, hash }], newest last
    consumedEvents: [],
    launchedEvents: [],
    metadata: {}, // token -> { name, symbol }
    alertedKeys: [],
    // Undelivered mid-poll alerts [{ key, alert }] (pass 53):
    // persisted so a restart before delivery does not lose an
    // alarm whose condition has since cleared. Optional on load
    // (pre-pass-53 state files have no such field); the writer
    // always writes it.
    pendingAlerts: [],
  };
}

const LOWER_ADDR = /^0x[0-9a-f]{40}$/;
const LOWER_HASH = /^0x[0-9a-f]{64}$/;
const ZERO_ADDR = '0x' + '00'.repeat(20);
const ZERO_HASH = '0x' + '00'.repeat(32);
const DECIMAL = /^(0|[1-9][0-9]*)$/;
// Field-width caps (pass 17): nonce/expiry are uint256 on chain
// (<= 78 digits), block/logIndex fit uint64. An unbounded decimal
// string in state is corruption, and BigInt() on a megabyte of
// digits is a startup CPU sink.
const UINT256_MAX = (1n << 256n) - 1n;
const UINT64_MAX = (1n << 64n) - 1n;
// Width AND value (pass 28): 78 digits can still exceed uint256
// and 20 digits can exceed uint64; the writer only ever persists
// on-chain words (<= uint256) and block/logIndex quantities the
// decoders now cap at uint64, so anything larger is corruption
// the served consumed set / index must not carry.
const decimalWithin = (v, maxDigits, maxValue) =>
  typeof v === 'string' && v.length <= maxDigits && DECIMAL.test(v) &&
  BigInt(v) <= maxValue;

function exactKeys(obj, keys, what) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    fail('invalid_state', `reader state ${what} is malformed`);
  }
  const actual = Object.keys(obj).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((k, i) => k !== expected[i])) {
    fail('invalid_state', `reader state ${what} has unexpected fields`);
  }
}

/// Load persisted state, or a fresh empty state. Returns
/// { state, launchedIncomplete, missingMetadataTokens,
/// launchedIncompleteError } — the incomplete fields are derived
/// (pass 59), never persisted: metadata covering only a subset of
/// the launched set, or a complete-metadata index the builder
/// rejects, loads as incomplete instead of refusing, so a restart
/// during a metadata outage keeps serving consumed freshness
/// after its first poll while the index stays gated.
function loadState(statePath, chainId, permitAddress, launchpadAddress, startBlock) {
  const fresh = () => ({
    state: emptyState(chainId, permitAddress, launchpadAddress, startBlock),
    launchedIncomplete: false,
    missingMetadataTokens: [],
    launchedIncompleteError: null,
  });
  if (!statePath) return fresh();
  // Read through a descriptor (pass 28 stat gate, pass 54 fd):
  // stat-then-readFileSync is two path lookups, so a FIFO/device
  // swapped in between blocked startup forever (or read as empty
  // state). O_NONBLOCK makes opening a FIFO return immediately,
  // fstat proves what was actually opened is a regular file,
  // and the read is bounded. A missing file is a fresh state;
  // anything present but not a regular file refuses to open.
  // O_NOFOLLOW (pass 59, cf. the seed file): a symlink at the
  // state path — broken or not — refuses instead of loading
  // whatever it points at; the parent directory's writability is
  // checked by the caller before this read, and the file's own
  // mode on the open descriptor below. The cap is generous:
  // state is one small record per launch/consumption, so
  // 256 MiB is on the order of a million events.
  const MAX_STATE_BYTES = 256 * 1024 * 1024;
  let fd;
  try {
    fd = openSync(
      statePath,
      fsConstants.O_RDONLY | fsConstants.O_NONBLOCK |
        (fsConstants.O_NOFOLLOW ?? 0),
    );
  } catch (err) {
    if (err.code === 'ENOENT') return fresh();
    if (err.code === 'ELOOP') {
      fail('invalid_state', `reader state at ${statePath} must not be a symlink; refusing to guess`);
    }
    fail('invalid_state', `reader state at ${statePath} cannot be opened: ${err.code}`);
  }
  let text;
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      fail('invalid_state', `reader state at ${statePath} is not a regular file; refusing to guess`);
    }
    // Group/other-writable state refuses before any read (pass
    // 59, mirroring the issuance log): write access to the state
    // is write access to the served consumed set — deleting a
    // consumption frees a live permit slot, and a planted
    // checkpoint/metadata set steers the screen. Checked on the
    // open descriptor, so the file checked is the file read.
    // Readability is not restricted: legacy 0o644 state (the
    // writer now creates 0o600) still loads.
    if ((stat.mode & 0o022) !== 0) {
      fail(
        'invalid_state',
        `reader state file permissions ${(stat.mode & 0o777).toString(8)} ` +
        `grant group/other write access; chmod 600: ${statePath}`,
      );
    }
    if (stat.size > MAX_STATE_BYTES) {
      fail('invalid_state', `reader state at ${statePath} is implausibly large; refusing to guess`);
    }
    const chunks = [];
    let total = 0;
    for (;;) {
      const buf = Buffer.alloc(1024 * 1024);
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (total > MAX_STATE_BYTES) {
        fail('invalid_state', `reader state at ${statePath} is implausibly large; refusing to guess`);
      }
      chunks.push(buf.subarray(0, n));
    }
    text = Buffer.concat(chunks, total).toString('utf8');
  } finally {
    closeSync(fd);
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    fail('invalid_state', `reader state at ${statePath} is not valid JSON; refusing to guess`);
  }
  // Duplicate keys (pass 54): JSON.parse keeps the last, so a
  // state file with two "checkpoints"/"consumedEvents" values
  // loaded a different history than a first-wins reader sees.
  if (hasDuplicateObjectKeys(text)) {
    fail('invalid_state', `reader state at ${statePath} has duplicate object keys; refusing to guess`);
  }
  // pendingAlerts is the one optional top-level field (pass 53):
  // state files written before it existed must still load (their
  // alertedKeys/checkpoints are the history that matters), while
  // any other extra or missing field is still corruption.
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    fail('invalid_state', 'reader state top level is malformed');
  }
  {
    const required = [
      'format', 'version', 'chainId', 'permitAddress', 'launchpadAddress',
      'startBlock', 'checkpoints', 'consumedEvents', 'launchedEvents',
      'metadata', 'alertedKeys',
    ];
    const actual = Object.keys(parsed);
    if (
      required.some((k) => !actual.includes(k)) ||
      actual.some((k) => !required.includes(k) && k !== 'pendingAlerts')
    ) {
      fail('invalid_state', 'reader state top level has unexpected fields');
    }
  }
  if (
    parsed.format !== READER_STATE_FORMAT ||
    parsed.version !== READER_STATE_VERSION ||
    !Array.isArray(parsed.checkpoints) ||
    !Array.isArray(parsed.consumedEvents) ||
    !Array.isArray(parsed.launchedEvents) ||
    parsed.metadata === null ||
    typeof parsed.metadata !== 'object' ||
    Array.isArray(parsed.metadata) ||
    !Array.isArray(parsed.alertedKeys) ||
    (parsed.pendingAlerts !== undefined && !Array.isArray(parsed.pendingAlerts))
  ) {
    fail('invalid_state', `reader state at ${statePath} has an unrecognized shape`);
  }
  if (
    parsed.chainId !== chainId ||
    parsed.permitAddress !== permitAddress ||
    parsed.launchpadAddress !== launchpadAddress ||
    // Restarting with a different startBlock against old state is
    // how history silently goes missing (lower startBlock: the gap
    // is never rescanned) or stale events linger (higher). The
    // operator resets the file to change it, deliberately.
    parsed.startBlock !== startBlock.toString()
  ) {
    fail(
      'invalid_state',
      'reader state belongs to a different deployment namespace; refusing to reuse it',
    );
  }
  // Writer invariants the loader must also enforce (pass 17): the
  // writer keeps at most MAX_CHECKPOINT_HISTORY checkpoints, so a
  // state file with thousands is corruption — and on a reorg the
  // walk-back would fire one eth_getBlockByNumber per stored
  // checkpoint before giving up.
  if (parsed.checkpoints.length > MAX_CHECKPOINT_HISTORY) {
    fail('invalid_state', 'reader state has more checkpoints than the writer keeps');
  }
  let prevBlock = null;
  for (const cp of parsed.checkpoints) {
    exactKeys(cp, ['block', 'hash'], 'checkpoint');
    if (!decimalWithin(cp.block, 20, UINT64_MAX) || !LOWER_HASH.test(cp.hash) ||
        cp.hash === ZERO_HASH) {
      fail('invalid_state', 'reader state checkpoint is malformed');
    }
    const block = BigInt(cp.block);
    if (block < startBlock || (prevBlock !== null && block <= prevBlock)) {
      fail('invalid_state', 'reader state checkpoints are not strictly increasing from startBlock');
    }
    prevBlock = block;
  }
  const latestCheckpoint = prevBlock;
  const checkpointHashByBlock = new Map(
    parsed.checkpoints.map((cp) => [cp.block, cp.hash]),
  );
  // Events without a covering checkpoint can never be produced by
  // the writer (persist is atomic) and wedge the daemon on restart
  // (the rescan re-fetches them into duplicate_event). Reject.
  const checkEventBlock = (e) => {
    if (!decimalWithin(e.blockNumber, 20, UINT64_MAX) ||
        !decimalWithin(e.logIndex, 20, UINT64_MAX)) {
      fail('invalid_state', 'reader state event block/logIndex is malformed');
    }
    const block = BigInt(e.blockNumber);
    if (block < startBlock || latestCheckpoint === null || block > latestCheckpoint) {
      fail('invalid_state', 'reader state event lies outside its checkpoints');
    }
    // An event sitting exactly on a checkpoint block must carry
    // that checkpoint's hash (pass 35): the writer only commits
    // placement-checked events under a canonical checkpoint, so a
    // mismatch is corruption — and serving it would keep an event
    // from a fork the checkpoint history says never happened.
    // Events between checkpoints have no stored hash to check
    // against; the next poll's placement/reorg checks cover them.
    const checkpointHash = checkpointHashByBlock.get(e.blockNumber);
    if (checkpointHash !== undefined && e.blockHash !== checkpointHash) {
      fail('invalid_state', 'reader state event blockHash disagrees with its checkpoint');
    }
  };
  // Re-validate the event history field by field: the served
  // consumed set and screening index are only as trustworthy as
  // this file, and a consumedKey that disagrees with its own
  // fields (or a foreign-namespace event) must not be served.
  const consumedIds = new Set();
  for (const e of parsed.consumedEvents) {
    exactKeys(
      e,
      [
        'chainId', 'permitAddress', 'launcher', 'launchParamsHash', 'nonce',
        'expiry', 'blockNumber', 'blockHash', 'transactionHash', 'logIndex',
        'consumedKey',
      ],
      'consumed event',
    );
    if (
      e.chainId !== chainId ||
      e.permitAddress !== permitAddress ||
      !LOWER_ADDR.test(e.launcher) || e.launcher === ZERO_ADDR ||
      !LOWER_HASH.test(e.launchParamsHash) || e.launchParamsHash === ZERO_HASH ||
      !decimalWithin(e.nonce, 78, UINT256_MAX) ||
      !decimalWithin(e.expiry, 78, UINT256_MAX) || e.expiry === '0' ||
      !LOWER_HASH.test(e.blockHash) || e.blockHash === ZERO_HASH ||
      !LOWER_HASH.test(e.transactionHash) || e.transactionHash === ZERO_HASH ||
      e.consumedKey !== consumedKey(chainId, permitAddress, e.launcher, e.nonce)
    ) {
      fail('invalid_state', 'reader state has malformed consumed events');
    }
    // Duplicate consumedKeys are accepted (pass 54): the writer
    // commits every PermitConsumed log the chain reports,
    // including a second consumption of one (launcher, nonce)
    // (endpoint corruption or a fork the checkpoint kept), and
    // reconciliation classifies it duplicate_consumption. The
    // loader refusing what the poll committed bricked restart
    // on exactly the state the daemon itself wrote. Duplicate
    // tx:logIndex ids below stay refused — one log cannot be
    // two events.
    checkEventBlock(e);
    const id = `${e.transactionHash}:${e.logIndex}`;
    if (consumedIds.has(id)) {
      fail('invalid_state', 'reader state has duplicate consumed log ids');
    }
    consumedIds.add(id);
  }
  const launchedIds = new Set();
  for (const e of parsed.launchedEvents) {
    exactKeys(
      e,
      [
        'chainId', 'launchpadAddress', 'token', 'creator', 'launchParamsHash',
        'nonce', 'blockNumber', 'blockHash', 'transactionHash', 'logIndex',
      ],
      'launched event',
    );
    if (
      e.chainId !== chainId ||
      e.launchpadAddress !== launchpadAddress ||
      !LOWER_ADDR.test(e.token) || e.token === ZERO_ADDR ||
      !LOWER_ADDR.test(e.creator) || e.creator === ZERO_ADDR ||
      !LOWER_HASH.test(e.launchParamsHash) || e.launchParamsHash === ZERO_HASH ||
      !decimalWithin(e.nonce, 78, UINT256_MAX) ||
      !LOWER_HASH.test(e.blockHash) || e.blockHash === ZERO_HASH ||
      !LOWER_HASH.test(e.transactionHash) || e.transactionHash === ZERO_HASH
    ) {
      fail('invalid_state', 'reader state has malformed launched events');
    }
    checkEventBlock(e);
    const id = `${e.transactionHash}:${e.logIndex}`;
    // Duplicate tx:logIndex ids stay refused — one log cannot be
    // two events, and the scan's seen-set means the writer
    // cannot persist one. Duplicate token / params hash /
    // (creator, nonce) are different since pass 59 (cf. duplicate
    // consumedKeys, pass 54): the poll now commits such a launch
    // pair with the index incomplete (buildLaunchedIndex rejects
    // it), so the loader refusing it would brick restart on
    // exactly the state the daemon itself wrote. It loads
    // incomplete below instead.
    if (launchedIds.has(id)) {
      fail('invalid_state', 'reader state has duplicate launched log ids');
    }
    launchedIds.add(id);
  }
  // Metadata is a subset of the launched set (pass 59): an extra
  // entry is corruption the writer prunes on reorg and never
  // persists, so it still refuses; a missing entry is the
  // persisted form of an incomplete index (a poll committed the
  // launch before its metadata could be read) and loads as
  // incomplete below instead of bricking restart.
  const launchedTokens = new Set(parsed.launchedEvents.map((e) => e.token));
  for (const [token, value] of Object.entries(parsed.metadata)) {
    if (!LOWER_ADDR.test(token) || !launchedTokens.has(token)) {
      fail('invalid_state', 'reader state metadata names an unlaunched token');
    }
    exactKeys(value, ['name', 'symbol'], 'metadata entry');
    // Length before buildLaunchedIndex spreads the strings to
    // count code points (pass 17). Caps match what the writer
    // can persist since pass 59, not the index caps: metadata is
    // fetched under decode caps (name 1024 bytes, symbol 256
    // bytes, empty allowed) and committed even when the index
    // build then rejects it (over the 256/64 code-point index
    // caps, or empty), so the loader refusing those shapes would
    // brick restart on the daemon's own state. They load
    // incomplete below; anything wider is still corruption.
    if (
      typeof value.name !== 'string' || value.name.length > 1024 ||
      typeof value.symbol !== 'string' || value.symbol.length > 256
    ) {
      fail('invalid_state', 'reader state metadata entry is malformed');
    }
  }
  const missingMetadataTokens = [...new Set(
    parsed.launchedEvents
      .map((e) => e.token)
      .filter((token) => !Object.hasOwn(parsed.metadata, token)),
  )];
  const alerted = new Set();
  for (const key of parsed.alertedKeys) {
    if (typeof key !== 'string' || key === '' || key.length > 1024 || alerted.has(key)) {
      fail('invalid_state', 'reader state alertedKeys are malformed');
    }
    alerted.add(key);
  }
  // Pending mid-poll alerts (pass 53): the writer only ever
  // persists a handful of small, JSON-safe payloads keyed by a
  // mid-poll dedupe key that is not yet in alertedKeys. Anything
  // else is corruption — an unbounded payload would be re-offered
  // to the alert handler every poll after restart, and a key
  // already alerted would double-fire an episode the operator
  // already saw. Payload shape is bounded generically (the five
  // alert types carry only strings, the chain id, and hash lists).
  if (parsed.pendingAlerts === undefined) parsed.pendingAlerts = [];
  if (parsed.pendingAlerts.length > 1024) {
    fail('invalid_state', 'reader state pendingAlerts are malformed');
  }
  const pendingKeys = new Set();
  const boundedAlertValue = (value, depth) => {
    if (typeof value === 'string') return value.length <= 1024;
    if (typeof value === 'number') return Number.isSafeInteger(value);
    if (Array.isArray(value)) {
      return depth < 2 && value.length <= 64 &&
        value.every((v) => boundedAlertValue(v, depth + 1));
    }
    return false;
  };
  for (const entry of parsed.pendingAlerts) {
    exactKeys(entry, ['key', 'alert'], 'pending alert');
    const { key, alert } = entry;
    if (
      typeof key !== 'string' || key === '' || key.length > 1024 ||
      !MID_POLL_ALERT_PREFIXES.some((prefix) => key.startsWith(prefix)) ||
      pendingKeys.has(key) || alerted.has(key) ||
      alert === null || typeof alert !== 'object' || Array.isArray(alert) ||
      Object.keys(alert).length > 16 ||
      typeof alert.type !== 'string' ||
      !key.startsWith(`${alert.type}:`) ||
      alert.chainId !== chainId ||
      !Object.values(alert).every((v) => boundedAlertValue(v, 0))
    ) {
      fail('invalid_state', 'reader state pendingAlerts are malformed');
    }
    pendingKeys.add(key);
  }
  // Index validation (pass 59): skipped while metadata is
  // incomplete (the build would abort on the missing entry by
  // design), and a build failure with complete metadata — a name
  // past the index caps, a duplicate position — loads as
  // incomplete rather than refusing, matching the poll path:
  // the consumed history in this file is still trustworthy, only
  // the screening index is unservable until a reorg drops the
  // offending token. Structural corruption above still refuses.
  let launchedIncomplete = missingMetadataTokens.length > 0;
  let launchedIncompleteError = launchedIncomplete
    ? new Error(
        `metadata missing for ${missingMetadataTokens.length} launched token(s)`,
      )
    : null;
  if (!launchedIncomplete) {
    try {
      buildLaunchedIndex(parsed.launchedEvents, parsed.metadata);
    } catch (err) {
      launchedIncomplete = true;
      launchedIncompleteError = err;
    }
  }
  return {
    state: parsed,
    launchedIncomplete,
    missingMetadataTokens,
    launchedIncompleteError,
  };
}

function persistState(statePath, state, json = JSON.stringify(state)) {
  const tmp = `${statePath}.tmp`;
  // The tmp name is predictable (pass 17): writeFileSync follows a
  // pre-planted symlink at `${statePath}.tmp` and overwrites its
  // target with state JSON. Unlink whatever is there, then create
  // exclusively (wx) with owner-only permissions, so the write can
  // only ever land in a fresh regular file we own.
  try {
    unlinkSync(tmp);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  const fd = openSync(tmp, 'wx', 0o600);
  try {
    writeFileSync(fd, json);
    fsyncSync(fd);
  } catch (err) {
    try { unlinkSync(tmp); } catch { /* best effort */ }
    throw err;
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, statePath);
  const dirFd = openSync(dirname(statePath), 'r');
  try {
    fsyncSync(dirFd);
  } finally {
    closeSync(dirFd);
  }
}

/// Create the daemon. Required: chainId, permitAddress,
/// launchpadAddress, authorityPkHash (expected on-chain
/// permit.authorityPkHash(); required, not optional, so forgetting
/// it cannot silently skip the wiring cross-check), startBlock
/// (deploy block; scanning never guesses), rpcs (non-empty array
/// of (method, params) functions —
/// one entry is a recorded single-provider trust assumption).
/// Optional: statePath (omit = in-memory only, rescan from
/// startBlock on restart), confirmations, stalenessBoundMs
/// (must exceed confirmations × block time + poll interval, or
/// the finalized-block age gate never opens), futureSkewBoundMs,
/// maxRange, catchUpChunkBlocks (pass 31 partial-commit bound),
/// getLogEntries() -> issuance-log entries for
/// reconciliation (omit = no compromise alarms; production wires
/// the log store), onAlert(alert), onError(err), nowMs().
export function createReaderDaemon(options = {}) {
  rejectUnknownOptions(
    options,
    new Set([
      'chainId', 'permitAddress', 'launchpadAddress', 'authorityPkHash',
      'startBlock', 'rpcs',
      'statePath', 'confirmations', 'stalenessBoundMs', 'futureSkewBoundMs',
      'maxRange', 'catchUpChunkBlocks', 'rpcTimeoutMs', 'alertTimeoutMs', 'getLogEntries',
      'onAlert', 'onError', 'nowMs',
    ]),
    'createReaderDaemon',
  );
  const {
    chainId,
    permitAddress,
    launchpadAddress,
    authorityPkHash,
    startBlock,
    rpcs,
    statePath = null,
    confirmations = DEFAULT_CONFIRMATIONS,
    stalenessBoundMs = DEFAULT_STALENESS_BOUND_MS,
    futureSkewBoundMs = 60_000,
    maxRange = 2000,
    catchUpChunkBlocks = DEFAULT_CATCH_UP_CHUNK_BLOCKS,
    rpcTimeoutMs = 30_000,
    alertTimeoutMs = 15_000,
    getLogEntries = null,
    onAlert = null,
    onError = null,
    nowMs = () => Date.now(),
  } = options;
  if (typeof nowMs !== 'function') {
    throw new TypeError('nowMs must be a function');
  }
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new TypeError('chainId must be a positive integer');
  }
  const permit = normalizeAddress(permitAddress, 'permitAddress');
  const launchpad = normalizeAddress(launchpadAddress, 'launchpadAddress');
  // A zero or duplicated address is a wiring typo that otherwise
  // polls happily forever, serving an empty consumed set / index
  // as fresh (pass 17; cf. factory config collisions, pass 6).
  if (permit === launchpad) {
    throw new TypeError('permitAddress and launchpadAddress must differ');
  }
  // The contract itself refuses a zero authority hash
  // (ZeroAuthorityPkHash), so zero here is a config typo that
  // would mismatch every poll instead of refusing at open.
  if (
    typeof authorityPkHash !== 'string' || !HEX32.test(authorityPkHash) ||
    authorityPkHash.toLowerCase() === ZERO_HASH
  ) {
    throw new TypeError('authorityPkHash must be a non-zero 32-byte hex hash');
  }
  const expectedAuthorityPkHash = authorityPkHash.toLowerCase();
  if (startBlock === null || startBlock === undefined) {
    throw new TypeError('startBlock is required (deploy block; never scan from genesis/head)');
  }
  // BigInt(true) === 1n and BigInt(1.5) throws a bare RangeError:
  // accept only the shapes an operator legitimately passes.
  if (
    !(
      (typeof startBlock === 'bigint' && startBlock >= 0n) ||
      (Number.isSafeInteger(startBlock) && startBlock >= 0) ||
      (typeof startBlock === 'string' && startBlock.length <= 20 &&
        /^(0|[1-9][0-9]*)$/.test(startBlock))
    )
  ) {
    throw new TypeError('startBlock must be a non-negative integer (bigint, safe integer, or decimal string)');
  }
  const startBlockBig = BigInt(startBlock);
  // Block numbers are uint64 (pass 28): a larger startBlock can
  // never be reached or checkpointed within the loader's caps.
  if (startBlockBig > UINT64_MAX) {
    throw new TypeError('startBlock exceeds uint64');
  }
  if (!Array.isArray(rpcs) || rpcs.length === 0 || rpcs.some((r) => typeof r !== 'function')) {
    throw new TypeError('rpcs must be a non-empty array of (method, params) functions');
  }
  if (!Number.isSafeInteger(confirmations) || confirmations < 0) {
    throw new TypeError('confirmations must be a non-negative integer');
  }
  // setTimeout/setInterval overflow past 2^31-1 ms and fire
  // immediately (pass 17): a huge rpcTimeoutMs meant every call
  // timed out at ~1ms, a huge staleness bound is operator error.
  if (!Number.isFinite(stalenessBoundMs) || stalenessBoundMs <= 0 || stalenessBoundMs > 2 ** 31 - 1) {
    throw new TypeError('stalenessBoundMs must be positive and within setTimeout range');
  }
  if (!Number.isFinite(futureSkewBoundMs) || futureSkewBoundMs < 0 || futureSkewBoundMs > 2 ** 31 - 1) {
    throw new TypeError('futureSkewBoundMs must be non-negative and within setTimeout range');
  }
  if (!Number.isSafeInteger(maxRange) || maxRange <= 0) {
    throw new TypeError('maxRange must be a positive integer');
  }
  if (!Number.isSafeInteger(catchUpChunkBlocks) || catchUpChunkBlocks <= 0) {
    throw new TypeError('catchUpChunkBlocks must be a positive integer');
  }
  if (getLogEntries !== null && typeof getLogEntries !== 'function') {
    throw new TypeError('getLogEntries must be a function or null');
  }
  if (!Number.isFinite(rpcTimeoutMs) || rpcTimeoutMs <= 0 || rpcTimeoutMs > 2 ** 31 - 1) {
    throw new TypeError('rpcTimeoutMs must be positive and within setTimeout range');
  }
  if (!Number.isFinite(alertTimeoutMs) || alertTimeoutMs <= 0 || alertTimeoutMs > 2 ** 31 - 1) {
    throw new TypeError('alertTimeoutMs must be positive and within setTimeout range');
  }
  if (statePath !== null && (typeof statePath !== 'string' || statePath === '')) {
    throw new TypeError('statePath must be a non-empty string or null');
  }
  for (const [name, fn] of [['onAlert', onAlert], ['onError', onError]]) {
    if (fn !== null && typeof fn !== 'function') {
      throw new TypeError(`${name} must be a function or null`);
    }
  }
  // Every provider call is time-bounded at the daemon level, not
  // just in createJsonRpcClient (pass 15): one hung provider used
  // to wedge the in-flight poll forever — freshness closed (fail
  // closed) but the daemon could never recover, even after the
  // provider came back, because pollOnce kept returning the stuck
  // promise. A timeout rejects the poll; the next tick retries.
  const providers = rpcs.map((rpc) => async (method, params) => {
    let timer;
    try {
      return await Promise.race([
        rpc(method, params),
        new Promise((_, reject) => {
          timer = setTimeout(
            () => reject(new ReaderDaemonError(
              'rpc_timeout',
              `${method} timed out after ${rpcTimeoutMs}ms`,
            )),
            rpcTimeoutMs,
          );
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  });

  if (statePath !== null) {
    // A state path in a missing directory (pass 28, cf. pass 26's
    // log store) loaded as empty state, then every poll failed at
    // persist with a raw ENOENT — health-ok-looking wiring that
    // could never scan. Refuse at open, where the operator is.
    let dirStat;
    try {
      dirStat = statSync(dirname(statePath));
    } catch {
      fail('invalid_state', `reader state directory ${dirname(statePath)} does not exist`);
    }
    if (!dirStat.isDirectory()) {
      fail('invalid_state', `reader state directory ${dirname(statePath)} is not a directory`);
    }
    // Group/other-writable parent refuses before the state file
    // is read (pass 59, mirroring the issuance log): anyone who
    // can write the directory can replace the state file the
    // rename-based persist trusts, whatever the file's own mode.
    if ((dirStat.mode & 0o022) !== 0) {
      fail(
        'invalid_state',
        `reader state directory permissions ${(dirStat.mode & 0o777).toString(8)} ` +
        `grant group/other write access; chmod 755 or stricter: ${dirname(statePath)}`,
      );
    }
  }
  const loaded = loadState(statePath, chainId, permit, launchpad, startBlockBig);
  let state = loaded.state;
  // Incomplete launched index (pass 59): derived by the loader,
  // updated at every poll commit. While set, getLaunched throws
  // and issuance/GET /tokens stay 503; getConsumed is unaffected
  // beyond the freshness gate, so recovery keeps working.
  let launchedIncomplete = loaded.launchedIncomplete;
  let missingMetadataTokens = loaded.missingMetadataTokens;
  let launchedIncompleteError = loaded.launchedIncompleteError;
  let lastFinalizedScannedAtMs = null;
  let finalizedBlock = null; // BigInt, last successfully scanned
  let finalizedBlockTimestampMs = null;
  let providerFinalizedHeads = [];
  let lastError = null;
  let lastAlertError = null;
  let pendingAlertCount = 0;
  // Undelivered mid-poll alerts by dedupe key (pass 52): the
  // payload is retained, not just the key. Previously only keys
  // were kept and a complete poll cleared them unconditionally,
  // so a transient condition (provider disagreement) whose
  // alert delivery failed was lost forever once providers agreed
  // again — violating the at-least-once contract above. Retried
  // at the start of every poll until the handler accepts.
  // Pass 53: the payloads are also persisted in state
  // (pendingAlerts, synced on every change below), so a restart
  // before delivery retries them instead of losing an alarm
  // whose condition has cleared. Seeded from the loaded state.
  const pendingMidPollAlerts = new Map(
    state.pendingAlerts.map(({ key, alert }) => [key, structuredClone(alert)]),
  );
  let rangeSize = maxRange;
  let rangeHalvedThisPoll = false;
  // Partial catch-up (pass 31): true after a poll committed scan
  // progress short of the finalized head; catchUpTargetBlock is
  // that head (decimal string), for operator visibility. Neither
  // is persisted — after a restart the checkpoint alone says how
  // far the scan got, and the gate starts closed regardless.
  let catchingUp = false;
  let catchUpTargetBlock = null;
  // Committed event-set versions (pass 30): bumped only when a poll
  // commits a changed consumed/launched set, so an unchanged set
  // can skip the O(history) reconciliation (which re-verifies the
  // whole issuance-log hash chain twice — ~20 s per poll at 20k
  // entries in reproduction, longer than the poll interval) and
  // the launched-index rebuild. Versions are assigned at commit,
  // never during a poll that may still fail: two different
  // uncommitted sets would otherwise share a version number and
  // the second would inherit the first's validation.
  let eventsVersion = 0;
  let launchedVersion = 0;
  // The state loader already built (validated) the initial index
  // — unless it loaded incomplete (pass 59), in which case no
  // version is validated and the first poll must re-attempt the
  // metadata fill / index build even if nothing launched since.
  let indexValidatedVersion = launchedIncomplete ? -1 : 0;
  // Last committed reconciliation: { eventsVersion, logLength,
  // logTip, pending: [{ alert, key }] }. The log tip hash chains
  // every earlier entry, so length+tip identify the history the
  // reconciliation ran against; pending alerts retry from here
  // without re-verifying the chain.
  let reconcileCache = null;
  // Early reconciliation on partial catch-up commits (pass 32):
  // alerts derived from a chunk's newly scanned events that the
  // handler has not accepted yet, retried on every later chunk
  // (and re-derived by the completing poll's full reconciliation,
  // so losing this in-memory list to a restart delays the alarm
  // to completion rather than losing it). partialVerifiedPrefix
  // is the longest issuance-log prefix a partial reconciliation
  // has chain-verified, so the next chunk — and the completing
  // poll — verify only the appended segment instead of re-hashing
  // the whole log per chunk.
  let pendingPartialAlerts = [];
  let partialVerifiedPrefix = null;
  let inFlight = null;
  let timer = null;
  // Launched-index cache (pass 18), keyed by launchedVersion
  // since pass 53: state identity changed on every poll commit
  // (structuredClone), so the first request after each poll
  // rebuilt (sort + validate) the whole index even when nothing
  // had launched — O(n log n) unauthenticated work per poll
  // interval as launches grow (~100 ms at 20k entries). The
  // version bumps exactly when the launched set or its metadata
  // changes at commit (new launch, reorg drop, metadata fill),
  // so an unchanged version is the same index. The index is
  // frozen, so sharing it across callers is safe.
  let launchedCache = null;
  // Consumed-set cache, keyed by eventsVersion (pass 29/53):
  // eventsVersion bumps on any consumed/launched change, which
  // conservatively covers every consumed-set change.
  let consumedCache = null;
  // Digest of the last state this process durably wrote (pass 35): a poll
  // that changes nothing (chain halted, finalized head unmoved)
  // used to rewrite + fsync the entire history every interval
  // forever. Unchanged state is skipped while the file is still
  // in place; a deleted/replaced file is rewritten, and the skip
  // is capped so an in-place external edit is overwritten within
  // a bounded number of polls (cf. snapshot publication, pass 32).
  let lastPersistedDigest = null;
  let persistSkips = 0;
  function persistIfChanged(stateToWrite) {
    const json = JSON.stringify(stateToWrite);
    const digest = createHash('sha256').update(json).digest('hex');
    if (digest === lastPersistedDigest && persistSkips < 60) {
      try {
        if (statSync(statePath).isFile()) {
          persistSkips += 1;
          return;
        }
      } catch { /* missing/unreadable: rewrite below */ }
    }
    persistState(statePath, stateToWrite, json);
    lastPersistedDigest = digest;
    persistSkips = 0;
  }

  // Mirror the in-memory pending map into a state object about to
  // be persisted (pass 53). Copies, so later map edits cannot
  // mutate a state object a poll already cloned/committed.
  function syncPendingAlerts(stateToWrite) {
    stateToWrite.pendingAlerts = [...pendingMidPollAlerts].map(([key, alert]) => ({
      key,
      alert: structuredClone(alert),
    }));
  }

  const checkpoint = () =>
    state.checkpoints.length ? state.checkpoints[state.checkpoints.length - 1] : null;

  function freshness() {
    return evaluateFreshness({
      nowMs: nowMs(),
      lastFinalizedScannedAtMs,
      finalizedBlockTimestampMs,
      stalenessBoundMs,
      providerFinalizedHeads,
      futureSkewBoundMs,
    });
  }

  // Split gates (pass 59): consumed freshness alone gates
  // getConsumed (recovery's only chain input); getLaunched
  // additionally requires a complete index, so issuance and
  // GET /tokens stay closed while metadata is incomplete even
  // though the consumed set is fresh and servable.
  function gateConsumed() {
    const fresh = freshness();
    if (!fresh.ok) {
      fail('stale_reader', `reader not fresh: ${fresh.reasons.join('; ')}`);
    }
  }

  function gateLaunched() {
    gateConsumed();
    if (launchedIncomplete) {
      fail(
        'launched_index_incomplete',
        'launched index incomplete: ' +
          (missingMetadataTokens.length > 0
            ? `metadata missing for ${missingMetadataTokens.length} launched token(s)`
            : 'launched index failed validation') +
          '; issuance paused until a poll completes the index',
      );
    }
  }

  async function blockHash(rpc, blockNumber) {
    const block = await rpc('eth_getBlockByNumber', [toHex(blockNumber), false]);
    if (block === null || typeof block !== 'object') {
      fail('rpc_error', `no block at ${blockNumber}`);
    }
    if (parseQuantity(block.number, 'block.number') !== blockNumber) {
      fail('rpc_error', `block number mismatch at ${blockNumber}`);
    }
    if (typeof block.hash !== 'string' || !HEX32.test(block.hash) ||
        block.hash.toLowerCase() === ZERO_HASH) {
      // Zero included (pass 40): a canonical block hash is never
      // zero, and persisting it as a checkpoint would make the
      // state loader refuse the daemon's own state on restart.
      fail('rpc_error', `malformed block hash at ${blockNumber}`);
    }
    return block.hash.toLowerCase();
  }

  // Finalized-head header: hash + timestamp (pass 20). The
  // timestamp is security-critical — it is what proves the head is
  // advancing — so it is parsed strictly here; other blockHash
  // callers do not need it and do not pay for the check.
  async function blockHeader(rpc, blockNumber) {
    const block = await rpc('eth_getBlockByNumber', [toHex(blockNumber), false]);
    if (block === null || typeof block !== 'object') {
      fail('rpc_error', `no block at ${blockNumber}`);
    }
    if (parseQuantity(block.number, 'block.number') !== blockNumber) {
      fail('rpc_error', `block number mismatch at ${blockNumber}`);
    }
    if (typeof block.hash !== 'string' || !HEX32.test(block.hash) ||
        block.hash.toLowerCase() === ZERO_HASH) {
      // Zero included (pass 40): a canonical block hash is never
      // zero, and persisting it as a checkpoint would make the
      // state loader refuse the daemon's own state on restart.
      fail('rpc_error', `malformed block hash at ${blockNumber}`);
    }
    const timestampSeconds = parseQuantity(block.timestamp, 'block.timestamp');
    if (timestampSeconds > BigInt(Math.floor(Number.MAX_SAFE_INTEGER / 1000))) {
      fail('rpc_error', `block timestamp out of range at ${blockNumber}`);
    }
    return {
      hash: block.hash.toLowerCase(),
      timestampMs: Number(timestampSeconds) * 1000,
    };
  }

  // Block hash with cross-provider agreement (pass 30): the
  // finalized head, eth_getLogs and metadata eth_calls were all
  // cross-checked, but checkpoint verification, the reorg
  // walk-back, event placement and the new checkpoint hash read
  // the primary alone — a primary returning the stored checkpoint
  // hash suppressed reorg detection while every other provider
  // reported a different canonical hash at that block, and the
  // orphaned events stayed served as fresh. Disagreement pauses
  // issuance like every other provider inconsistency.
  async function blockHashAll(blockNumber) {
    const hashes = await Promise.all(providers.map((rpc) => blockHash(rpc, blockNumber)));
    if (new Set(hashes).size > 1) {
      providerFinalizedHeads = [];
      await fireAlert(
        {
          type: 'provider_block_disagreement',
          chainId,
          block: blockNumber.toString(),
          providerBlockHashes: hashes,
        },
        // Episode key (pass 53, cf. provider_disagreement): the
        // per-block key minted a new alert every poll while a
        // provider flipped hashes at advancing heights (the
        // pass-51 recheck reads blockHashAll(finalized) each
        // poll) — alert spam, unbounded alertedKeys/pending
        // growth, and a persisted pending list the loader's cap
        // would then refuse on restart.
        'provider_block_disagreement:episode',
      );
      fail('provider_disagreement', `providers disagree on the block hash at ${blockNumber}`);
    }
    return hashes[0];
  }

  // eth_getLogs with range halving: providers cap ranges differently;
  // halve on RPC error down to a single block, never retry the
  // identical failing range forever. Decode errors are not retried.
  async function getLogs(rpc, address, topic0, fromBlock, toBlock) {
    let end = toBlock;
    for (;;) {
      let logs;
      try {
        logs = await rpc('eth_getLogs', [
          { address, topics: [topic0], fromBlock: toHex(fromBlock), toBlock: toHex(end) },
        ]);
      } catch (err) {
        // A timeout is not a range-size signal: halving would just
        // queue more timed-out calls against a hung provider.
        if (err?.code === 'rpc_timeout') throw err;
        const size = end - fromBlock + 1n;
        if (size <= 1n) throw err;
        end = fromBlock + size / 2n - 1n;
        rangeSize = Math.max(1, Math.floor(rangeSize / 2));
        rangeHalvedThisPoll = true;
        continue;
      }
      if (!Array.isArray(logs)) fail('rpc_error', 'eth_getLogs did not return an array');
      if (logs.length > MAX_LOGS_PER_RANGE) {
        // Injected RPCs bypass createJsonRpcClient's cap (pass
        // 40): halve like a range error so dense ranges scan in
        // pieces; one block over the cap is corruption (see
        // MAX_LOGS_PER_RANGE gas bound).
        const size = end - fromBlock + 1n;
        if (size <= 1n) {
          fail(
            'rpc_error',
            `eth_getLogs returned ${logs.length} logs for a single block (> ${MAX_LOGS_PER_RANGE})`,
          );
        }
        end = fromBlock + size / 2n - 1n;
        rangeSize = Math.max(1, Math.floor(rangeSize / 2));
        rangeHalvedThisPoll = true;
        continue;
      }
      return { logs, scannedTo: end };
    }
  }

  // Canonical form of a raw log for cross-provider comparison.
  // Malformed entries stringify as-is; providers returning the
  // same malformed log still fail strict decode downstream.
  function canonicalLog(log) {
    if (log === null || typeof log !== 'object') return JSON.stringify(log);
    const lower = (v) => (typeof v === 'string' ? v.toLowerCase() : v);
    // Quantities compare by value, not spelling (pass 15): providers
    // differ on leading zeros ("0x010" vs "0x10") and occasionally
    // return JSON numbers; byte-comparing the raw field turned that
    // formatting difference into a false provider_disagreement that
    // paused issuance. Unparseable values compare raw and still
    // fail strict decode downstream.
    const quantity = (v) => {
      if (Number.isSafeInteger(v) && v >= 0) return String(v);
      if (typeof v === 'string' && v.length <= 66 && /^0x[0-9a-fA-F]+$/.test(v)) return BigInt(v).toString();
      return v;
    };
    // Shape caps before stringify (pass 53): a malicious provider
    // could return millions of empty topics (fits the response
    // cap) and the map/stringify/sort amplified it every poll.
    // Oversized shapes compare by marker; strict decode rejects
    // them downstream either way.
    const topics = Array.isArray(log.topics)
      ? (log.topics.length > 8 ||
          log.topics.some((t) => typeof t !== 'string' || t.length > 66)
          ? `malformed-topics:${log.topics.length}`
          : log.topics.map(lower))
      : log.topics;
    const data = typeof log.data === 'string' && log.data.length > 4096
      ? `oversized-data:${log.data.length}`
      : lower(log.data);
    return JSON.stringify([
      lower(log.address),
      topics,
      data,
      quantity(log.blockNumber),
      lower(log.blockHash),
      lower(log.transactionHash),
      quantity(log.logIndex),
      log.removed === true,
    ]);
  }

  // eth_getLogs from every provider; all must agree on the logs
  // inside the range every provider actually scanned (halving may
  // differ per provider). Returns the primary's logs.
  async function getLogsAll(address, topic0, fromBlock, toBlock) {
    const results = [];
    for (const rpc of providers) {
      results.push(await getLogs(rpc, address, topic0, fromBlock, toBlock));
    }
    const scannedTo = results.reduce(
      (min, r) => (r.scannedTo < min ? r.scannedTo : min),
      results[0].scannedTo,
    );
    if (results.length > 1) {
      const sets = results.map((r) =>
        r.logs
          .filter((log) => {
            try {
              if (typeof log.blockNumber === 'string' && log.blockNumber.length > 66) {
                return true; // oversized quantity: malformed, keep for decode to reject
              }
              return BigInt(log.blockNumber) <= scannedTo;
            } catch {
              return true; // malformed: keep, comparison/decode will fail
            }
          })
          .map(canonicalLog)
          .sort()
          .join('\n'),
      );
      if (new Set(sets).size > 1) {
        providerFinalizedHeads = [];
        await fireAlert(
          {
            type: 'provider_log_disagreement',
            chainId,
            address,
            fromBlock: fromBlock.toString(),
            toBlock: scannedTo.toString(),
          },
          // Episode key, not range key (pass 30): the range
          // advances with the finalized head, so a range-keyed
          // dedupe re-alerted every poll for one continuing
          // disagreement and leaked a pending key per poll when
          // delivery failed. The key is pruned on the next
          // successful poll, re-arming the alarm for a new episode.
          `provider_log_disagreement:${address}:episode`,
        );
        fail(
          'provider_disagreement',
          'providers disagree on eth_getLogs results for a finalized range',
        );
      }
    }
    return { logs: results[0].logs, scannedTo };
  }

  // eth_call from every provider; all must return identical bytes.
  // `disagreement` names the alert for the call's purpose: token
  // metadata by default, the wiring cross-check passes its own so
  // operators are not told a wiring call was a metadata read.
  async function ethCallAll(
    call,
    blockHex,
    disagreement = {
      type: 'provider_metadata_disagreement',
      message: 'providers disagree on token metadata eth_call',
      // Pass 59: a metadata disagreement impeaches only the
      // screening index, not the consumed set, so it must not
      // clear consumed freshness (the poll commits with the
      // index incomplete; if a later step of that poll fails,
      // the previously committed consumed set stays servable
      // within its staleness bound). The wiring cross-check
      // passes clearFreshness: true — a wiring disagreement
      // impeaches everything the poll would serve.
      clearFreshness: false,
    },
  ) {
    const results = [];
    for (const rpc of providers) {
      results.push(await rpc('eth_call', [call, blockHex]));
    }
    const normalized = results.map((r) => (typeof r === 'string' ? r.toLowerCase() : r));
    if (new Set(normalized).size > 1) {
      if (disagreement.clearFreshness) {
        providerFinalizedHeads = [];
        finalizedBlockTimestampMs = null;
        lastFinalizedScannedAtMs = null;
      }
      await fireAlert(
        { type: disagreement.type, chainId, to: call.to, data: call.data },
        `${disagreement.type}:${call.to}:${call.data}`,
      );
      fail('provider_disagreement', disagreement.message);
    }
    return results[0];
  }

  // Strict one-word decoders for the wiring cross-check: the
  // return must be exactly one 32-byte word, and an address word
  // must carry zero padding — a non-zero-padded word is not the
  // address it suffix-matches, it is endpoint/contract corruption
  // the comparison must not wave through. Returns null on any
  // malformed shape; the caller reports it as a mismatch without
  // echoing provider-controlled bytes into the alert/log.
  function decodeAddressWord(raw) {
    if (typeof raw !== 'string' || !HEX32.test(raw)) return null;
    const word = raw.slice(2).toLowerCase();
    if (word.slice(0, 24) !== '00'.repeat(12)) return null;
    return '0x' + word.slice(24);
  }
  function decodeHashWord(raw) {
    if (typeof raw !== 'string' || !HEX32.test(raw)) return null;
    return raw.toLowerCase();
  }

  // On-chain wiring cross-check, every poll, at the finalized
  // block the providers just agreed on, before any scanning or
  // serving: the launchpad must point at the configured permit
  // contract, the permit contract's registered consumer must be
  // the configured launchpad (zero until setConsumer runs), and
  // its authority hash must be the configured one. Any mismatch
  // — including a malformed return word — clears freshness at
  // once, alerts once per episode, and fails the poll, so
  // issuance stays 503 instead of signing permits the on-chain
  // stack will reject (or screening against a stale stack).
  async function checkWiring(finalized) {
    const blockHex = toHex(finalized);
    const checks = [
      {
        check: 'launchpad.permitContract',
        call: { to: launchpad, data: PERMIT_CONTRACT_SELECTOR },
        decode: decodeAddressWord,
        expected: permit,
      },
      {
        check: 'permit.consumer',
        call: { to: permit, data: CONSUMER_SELECTOR },
        decode: decodeAddressWord,
        expected: launchpad,
      },
      {
        check: 'permit.authorityPkHash',
        call: { to: permit, data: AUTHORITY_PK_HASH_SELECTOR },
        decode: decodeHashWord,
        expected: expectedAuthorityPkHash,
      },
    ];
    for (const { check, call, decode, expected } of checks) {
      const raw = await ethCallAll(call, blockHex, {
        type: 'provider_wiring_disagreement',
        message: `providers disagree on wiring eth_call ${check}`,
        clearFreshness: true,
      });
      const actual = decode(raw);
      if (actual !== expected) {
        providerFinalizedHeads = [];
        finalizedBlockTimestampMs = null;
        lastFinalizedScannedAtMs = null;
        await fireAlert(
          {
            type: 'wiring_mismatch',
            chainId,
            check,
            expected,
            // Shape only for a malformed word: provider bytes
            // never land verbatim in the alert (cf. parseQuantity).
            actual: actual ?? `malformed return (length ${
              typeof raw === 'string' ? raw.length : typeof raw
            })`,
            finalizedBlock: finalized.toString(),
          },
          'wiring_mismatch:episode',
        );
        fail(
          'wiring_mismatch',
          `on-chain wiring mismatch: ${check} is ${
            actual ?? 'a malformed return word'
          }, expected ${expected} at finalized block ${finalized}`,
        );
      }
    }
  }

  async function doPoll() {
    rangeHalvedThisPoll = false;
    // Retry undelivered mid-poll alerts first (pass 52): their
    // condition may have cleared, so nothing later in this poll
    // would re-derive them.
    for (const [key, alert] of [...pendingMidPollAlerts]) {
      await fireAlert(alert, key);
    }
    // Chain identity per provider, every poll (pass 15): verifying
    // once at startup meant an endpoint repointed to another chain
    // afterwards was never rechecked — with a single provider every
    // later check is self-consistent on the wrong chain. One extra
    // call per provider per poll is cheap insurance.
    for (let i = 0; i < providers.length; i++) {
      const seen = parseQuantity(await providers[i]('eth_chainId', []), 'eth_chainId');
      if (seen !== BigInt(chainId)) {
        providerFinalizedHeads = [];
        // Alert like provider disagreement (pass 53): an endpoint
        // repointed to another chain paused issuance silently —
        // only the poll-failure log line said why.
        await fireAlert(
          {
            type: 'provider_chain_mismatch',
            chainId,
            providerIndex: i,
            seenChainId: seen.toString(),
          },
          'provider_chain_mismatch:episode',
        );
        fail('chain_mismatch', `provider ${i} is on chain ${seen}, expected ${chainId}`);
      }
    }

    const heads = await Promise.all(
      providers.map(async (rpc) => parseQuantity(await rpc('eth_blockNumber', []), 'eth_blockNumber')),
    );
    const finalizedCandidates = heads.map((h) => finalizedThrough(h, confirmations));
    if (finalizedCandidates.some((f) => f === null)) {
      fail('rpc_error', 'chain shorter than confirmation depth; nothing finalized yet');
    }
    // Finalized head still before startBlock (pass 28): nothing
    // has been scanned, so the poll must fail and the gate stay
    // closed. Previously this fell through, marked the scan fresh,
    // and served an empty consumed set / screening index as
    // complete — a typo'd future startBlock silently disabled the
    // duplicate-name screen and the live-permit check until the
    // chain reached it. A deploy block ahead of finality simply
    // waits here, failing closed, until it finalizes.
    const finalizedEarly = finalizedCandidates.reduce((a, b) => (a < b ? a : b));
    if (finalizedEarly < startBlockBig) {
      providerFinalizedHeads = [];
      fail(
        'start_block_ahead',
        `finalized block ${finalizedEarly} is before startBlock ${startBlockBig}; nothing scanned yet`,
      );
    }
    // The slowest provider bounds the finalized head (min): a
    // lagging provider therefore pauses issuance via the block-age
    // gate below instead of letting the fast providers vouch for
    // state it has not seen. Fail-closed, by design.
    const finalized = finalizedCandidates.reduce((a, b) => (a < b ? a : b));
    const finalizedHeaders = await Promise.all(
      providers.map((rpc) => blockHeader(rpc, finalized)),
    );
    const finalizedHashes = finalizedHeaders.map((h) => h.hash);
    const finalizedTimestamps = finalizedHeaders.map((h) => h.timestampMs);
    // Hash AND timestamp must agree: one block has one timestamp,
    // so same-hash/different-timestamp means a provider is
    // inventing the very field the age gate trusts (pass 20).
    if (new Set(finalizedHashes).size > 1 || new Set(finalizedTimestamps).size > 1) {
      providerFinalizedHeads = finalizedHashes;
      finalizedBlockTimestampMs = null;
      const alert = {
        type: 'provider_disagreement',
        chainId,
        finalizedBlock: finalized.toString(),
        providerFinalizedHeads: finalizedHashes,
        providerFinalizedTimestampsMs: finalizedTimestamps,
      };
      // Episode key (pass 30, cf. provider_log_disagreement):
      // keying on the finalized block re-alerted every poll while
      // one disagreement persisted and grew alertedKeys/pending
      // without bound.
      await fireAlert(alert, 'provider_disagreement:episode');
      fail('provider_disagreement', 'providers disagree on the finalized head hash or timestamp');
    }
    // Wiring cross-check at the agreed finalized block, before
    // scanning/serving anything from it (see checkWiring).
    await checkWiring(finalized);
    // Work on a copy; commit only after durable persist.
    const next = structuredClone(state);
    let eventsChanged = false;
    let launchedChanged = false;
    const cp = next.checkpoints.length ? next.checkpoints[next.checkpoints.length - 1] : null;
    if (cp && BigInt(cp.block) > finalized) {
      providerFinalizedHeads = [];
      fail('checkpoint_ahead', `checkpoint ${cp.block} is ahead of finalized ${finalized}`);
    }
    if (cp) {
      const canonical =
        BigInt(cp.block) === finalized ? finalizedHashes[0] : await blockHashAll(BigInt(cp.block));
      if (canonical !== cp.hash) {
        // Reorg: walk back through stored checkpoints.
        let ancestor = null;
        for (let i = next.checkpoints.length - 1; i >= 0; i--) {
          const candidate = next.checkpoints[i];
          if ((await blockHashAll(BigInt(candidate.block))) === candidate.hash) {
            ancestor = i;
            break;
          }
        }
        if (ancestor === null) {
          providerFinalizedHeads = [];
          await fireAlert(
            {
              type: 'checkpoint_reorg_unrecoverable',
              chainId,
              checkpointBlock: cp.block,
              checkpointHash: cp.hash,
            },
            `checkpoint_reorg_unrecoverable:${cp.block}:${cp.hash}`,
          );
          fail(
            'checkpoint_reorg',
            'checkpoint reorg deeper than stored history; operator must reset reader state',
          );
        }
        const keepThrough = BigInt(next.checkpoints[ancestor].block);
        next.checkpoints = next.checkpoints.slice(0, ancestor + 1);
        const consumedBefore = next.consumedEvents.length;
        const launchedBefore = next.launchedEvents.length;
        next.consumedEvents = next.consumedEvents.filter(
          (e) => BigInt(e.blockNumber) <= keepThrough,
        );
        next.launchedEvents = next.launchedEvents.filter(
          (e) => BigInt(e.blockNumber) <= keepThrough,
        );
        if (next.consumedEvents.length !== consumedBefore) eventsChanged = true;
        if (next.launchedEvents.length !== launchedBefore) {
          eventsChanged = true;
          launchedChanged = true;
        }
        const liveTokens = new Set(next.launchedEvents.map((e) => e.token));
        for (const token of Object.keys(next.metadata)) {
          if (!liveTokens.has(token)) delete next.metadata[token];
        }
        // alertedKeys deliberately kept: alarms are append-only.
        // Walk-back alarm (pass 54): a finalized checkpoint
        // being orphaned is exactly the event an operator must
        // hear about, but it used to pass silently — only the
        // unrecoverable case alerted, so a deep-but-recoverable
        // reorg dropped served events with no signal. Fired
        // before the rescan, deduped per orphaned checkpoint
        // (block+hash), so retries of this poll do not re-alert
        // while a later, different walk-back does.
        const walkbackKey = `checkpoint_reorg_walkback:${cp.block}:${cp.hash}`;
        await fireAlert(
          {
            type: 'checkpoint_reorg_walkback',
            chainId,
            fromBlock: cp.block,
            toBlock: keepThrough.toString(),
            checkpointHash: cp.hash,
            droppedConsumed: consumedBefore - next.consumedEvents.length,
            droppedLaunched: launchedBefore - next.launchedEvents.length,
          },
          walkbackKey,
        );
        // Mirror a delivered key into `next` (fireAlert records
        // it on the committed state, which this poll replaces at
        // commit): without it a partial commit would forget the
        // delivery and a later walk-back to the same ancestor
        // could re-fire it.
        if (
          state.alertedKeys.includes(walkbackKey) &&
          !next.alertedKeys.includes(walkbackKey)
        ) {
          next.alertedKeys.push(walkbackKey);
        }
      }
    }

    // A decoded event must lie inside the range that was asked
    // for and carry that block's canonical hash. Outside-range or
    // wrong-hash logs are endpoint corruption (or worse): a
    // pre-startBlock consumption planted in the index would burn
    // a nonce in signer policy that was never consumed here.
    const blockHashCache = new Map([[finalized.toString(), finalizedHashes[0]]]);
    async function checkEventPlacement(event, range, scannedTo, cache) {
      const block = BigInt(event.blockNumber);
      if (block < range.fromBlock || block > range.toBlock) {
        providerFinalizedHeads = [];
        fail(
          'rpc_error',
          `provider returned a log at block ${block} outside requested range ${range.fromBlock}-${range.toBlock}`,
        );
      }
      if (block > scannedTo) return; // halving overlap; checked when re-fetched
      let canonical = cache.get(event.blockNumber);
      if (canonical === undefined) {
        canonical = await blockHashAll(block);
        cache.set(event.blockNumber, canonical);
      }
      if (event.blockHash !== canonical) {
        providerFinalizedHeads = [];
        fail(
          'rpc_error',
          `log at block ${block} carries blockHash ${event.blockHash}, canonical is ${canonical}`,
        );
      }
    }

    // Scan forward in bounded ranges.
    const seenConsumed = new Set(
      next.consumedEvents.map((e) => `${e.transactionHash}:${e.logIndex}`),
    );
    const seenLaunched = new Set(
      next.launchedEvents.map((e) => `${e.transactionHash}:${e.logIndex}`),
    );
    let scannedThrough =
      next.checkpoints.length > 0
        ? BigInt(next.checkpoints[next.checkpoints.length - 1].block)
        : null;
    // Chunk bound for this poll (pass 31): measured from the
    // checkpoint this poll started at (after any reorg walk-back,
    // so a reorg rescan is chunked too), never from startBlock —
    // a daemon that is merely behind commits progress each poll
    // instead of rescanning the whole backlog in one unbounded
    // poll whose failure discards everything. At least one range
    // always scans, so progress is guaranteed even when a single
    // range exceeds the chunk.
    const scanStartBlock = scannedThrough ?? startBlockBig - 1n;
    // Events this poll scans in (pass 32): the incremental
    // reconciliation input on a partial commit. Events committed
    // by earlier chunks/processes are not re-matched per chunk —
    // the completing poll's full reconciliation covers them.
    const addedConsumed = [];
    const addedLaunched = [];
    for (;;) {
      const range = nextScanRange({
        checkpointBlock: scannedThrough,
        startBlock: startBlockBig,
        finalizedHead: finalized,
        maxRange: rangeSize,
      });
      if (!range) break;
      const consumed = await getLogsAll(permit, PERMIT_CONSUMED_TOPIC0, range.fromBlock, range.toBlock);
      const launched = await getLogsAll(launchpad, LAUNCHED_TOPIC0, range.fromBlock, range.toBlock);
      // The two filters may have halved independently; only advance
      // through blocks both actually scanned.
      const scannedTo =
        consumed.scannedTo < launched.scannedTo ? consumed.scannedTo : launched.scannedTo;
      // Logs in the halving overlap (scannedTo < block <= toBlock)
      // are neither agreed across providers nor scanned yet: skip
      // them BEFORE decoding (pass 15). Decoding the primary's
      // overlap copy first let a malformed/fabricated overlap log
      // wedge every poll with decode_error, pre-empting the
      // provider-disagreement alarm that fires when the scan
      // actually reaches that block. Out-of-range logs still fail.
      const overlapSkip = (log) => {
        const raw = log?.blockNumber;
        let block = null;
        if (Number.isSafeInteger(raw) && raw >= 0) block = BigInt(raw);
        else if (typeof raw === 'string' && raw.length <= 66 && /^0x[0-9a-fA-F]+$/.test(raw)) block = BigInt(raw);
        if (block === null) return false; // decoder will reject it
        if (block > range.toBlock || block < range.fromBlock) {
          providerFinalizedHeads = [];
          fail(
            'rpc_error',
            `provider returned a log at block ${block} outside requested range ${range.fromBlock}-${range.toBlock}`,
          );
        }
        return block > scannedTo;
      };
      for (const log of consumed.logs) {
        if (overlapSkip(log)) continue;
        const event = decodePermitConsumedLog(log, { chainId, permitAddress: permit });
        await checkEventPlacement(event, range, scannedTo, blockHashCache);
        if (BigInt(event.blockNumber) > scannedTo) continue; // re-fetched next range
        const id = `${event.transactionHash}:${event.logIndex}`;
        if (seenConsumed.has(id)) fail('duplicate_event', `duplicate PermitConsumed log ${id}`);
        seenConsumed.add(id);
        next.consumedEvents.push(event);
        addedConsumed.push(event);
        eventsChanged = true;
      }
      for (const log of launched.logs) {
        if (overlapSkip(log)) continue;
        const event = decodeLaunchedLog(log, { chainId, launchpadAddress: launchpad });
        await checkEventPlacement(event, range, scannedTo, blockHashCache);
        if (BigInt(event.blockNumber) > scannedTo) continue;
        const id = `${event.transactionHash}:${event.logIndex}`;
        if (seenLaunched.has(id)) fail('duplicate_event', `duplicate Launched log ${id}`);
        seenLaunched.add(id);
        next.launchedEvents.push(event);
        addedLaunched.push(event);
        eventsChanged = true;
        launchedChanged = true;
      }
      scannedThrough = scannedTo;
      if (scannedTo >= finalized) break;
      if (scannedTo - scanStartBlock >= BigInt(catchUpChunkBlocks)) break;
    }
    // Complete only when the scan reached this poll's finalized
    // head. Anything short is a partial catch-up commit below:
    // progress persists, the gate stays (or goes) closed, and
    // only this chunk's new events are reconciled early (pass 32).
    const scanComplete = scannedThrough !== null && scannedThrough >= finalized;

    // Reconciliation runs BEFORE metadata fetch / index build
    // (pass 53): a launched token whose name() exceeds the index
    // caps (or malformed metadata all providers agree on, or a
    // duplicate the index rejects) used to throw here every poll,
    // so the unmatched-launch compromise alarm for that very
    // token — and every other unmatched event in range — never
    // fired. The alarm is the reader's reason to exist; since
    // pass 59 metadata failure below marks the index incomplete
    // and the poll still commits, after alarms.
    const nextEventsVersion = eventsVersion + (eventsChanged ? 1 : 0);
    let nextLaunchedVersion = launchedVersion + (launchedChanged ? 1 : 0);

    // Reconciliation alarms (compromise detection), at-least-once:
    // deliver first, record the dedupe key only for alerts the
    // handler accepted, then persist. Marking before delivery (the
    // old order) lost the alarm forever if the handler threw or
    // the process died between persist and delivery.
    //
    // Cached by committed event-set version + log length/tip
    // (pass 30): reconciliation re-verifies the entire issuance
    // log hash chain in both cores, which at 20k entries took
    // ~20 s of event-loop-blocking work on every poll even when
    // nothing had changed — longer than the poll interval, so
    // issuance/health starved behind the reader as history grew.
    // The tip hash chains every earlier entry, so length+tip
    // identify the log history; the event version identifies the
    // event set. Undelivered alerts retry from the cache. The
    // cache is promoted only at commit (below), so a poll that
    // fails after reconciling cannot leave a cache entry a
    // different event set would inherit.
    let pendingReconcileCache = null;
    // Set when a complete reconciliation has merged the partial
    // list; the list itself is cleared only at commit (pass 54).
    let partialAlertsSuperseded = false;
    // Longest log prefix already chain-verified by an earlier
    // reconciliation (complete or partial) that still matches the
    // entries actually passed; a shrunk or re-tipped log matches
    // no candidate and is verified in full (pass 30/32).
    const verifiedPrefixFor = (entries) => {
      let best = null;
      const candidates = [
        reconcileCache
          ? { length: reconcileCache.logLength, tip: reconcileCache.logTip }
          : null,
        partialVerifiedPrefix,
      ];
      for (const candidate of candidates) {
        if (!candidate || entries.length < candidate.length) continue;
        if (
          candidate.length > 0 &&
          entries[candidate.length - 1]?.entryHash !== candidate.tip
        ) {
          continue;
        }
        if (!best || candidate.length > best.length) best = candidate;
      }
      return best;
    };
    if (getLogEntries && scanComplete) {
      const entries = getLogEntries();
      if (!Array.isArray(entries)) {
        fail('invalid_params', 'getLogEntries must return an array');
      }
      const logLength = entries.length;
      const logTip = logLength ? entries[logLength - 1]?.entryHash ?? null : null;
      const cacheHit =
        reconcileCache !== null &&
        reconcileCache.eventsVersion === nextEventsVersion &&
        reconcileCache.logLength === logLength &&
        reconcileCache.logTip === logTip &&
        (logLength === 0 || typeof logTip === 'string');
      let alerts;
      if (cacheHit) {
        alerts = reconcileCache.pending;
      } else {
        // Incremental chain verification (pass 30, extended to
        // partial-chunk prefixes in pass 32): only entries
        // appended since the verified prefix are re-hashed.
        const verifiedLogPrefix = verifiedPrefixFor(entries);
        const consumedRec = reconcileConsumedEvents(next.consumedEvents, entries, {
          verifiedLogPrefix,
        });
        const launchedRec = reconcileLaunchedEvents(next.launchedEvents, entries, {
          chainId,
          permitAddress: permit,
          verifiedLogPrefix,
        });
        alerts = [...consumedRec.alerts, ...launchedRec.alerts].map((alert) => ({
          alert,
          key: `${alert.type}:${alert.transactionHash}:${alert.logIndex}`,
        }));
      }
      const alerted = new Set(next.alertedKeys);
      const pending = [];
      // Pass 52: merge undelivered partial-chunk alerts (and any
      // cache pending a cache-miss recompute would drop): an
      // event reorged out before completion is not re-derived by
      // this reconciliation, so clearing the partial list below
      // without merging lost its alarm.
      const seenAlertKeys = new Set();
      const allAlerts = [
        ...alerts,
        ...pendingPartialAlerts,
        ...(reconcileCache?.pending ?? []),
      ];
      for (const { alert, key } of allAlerts) {
        if (alerted.has(key) || seenAlertKeys.has(key)) continue;
        seenAlertKeys.add(key);
        if (await deliverAlert(alert)) {
          next.alertedKeys.push(key);
          alerted.add(key);
        } else {
          // Copy: the handler saw (and could mutate) the original.
          pending.push({ alert: { ...alert }, key });
        }
      }
      pendingAlertCount = pending.length;
      pendingReconcileCache = {
        eventsVersion: nextEventsVersion,
        logLength,
        logTip,
        pending,
      };
      // The full reconciliation supersedes the partial list: its
      // alerts were merged above and deduped by key, so the
      // in-memory partial retries must not fire again afterwards.
      // But do not clear the list yet (pass 54): steps after
      // reconciliation can still throw (the finalized recheck,
      // persist; metadata failure no longer does, pass 59),
      // discarding `next` and
      // pendingReconcileCache with it — clearing here lost an
      // undelivered partial alert whose event had been reorged
      // out, since no later poll re-derives it. The list is
      // cleared at commit below, once the merged pending set is
      // the committed reconcile cache; a throw before then keeps
      // it for the next poll's merge (duplicates possible if an
      // alert was delivered above but its key was discarded —
      // at-least-once, as everywhere here).
      partialAlertsSuperseded = true;
      partialVerifiedPrefix = { length: logLength, tip: logTip };
    } else if (getLogEntries && !scanComplete) {
      // Early reconciliation of this chunk's new events (pass 32).
      // Pass 31 deferred every alarm to the completing poll, so a
      // catch-up stalled on a provider error also stalled the
      // compromise alarm for an unmatched event already committed
      // in an early chunk — indefinitely, with pendingAlerts
      // reporting 0. Matching only the newly scanned events is
      // sound because the issuance log is a complete local record:
      // an entry is appended before its signature is released, so
      // a consumed/launched event with no matching entry now will
      // still have none when catch-up completes; later chunks add
      // events, never log entries for earlier ones. The cost is
      // bounded per chunk (log index build + appended-segment
      // chain verification via the verified prefix), not
      // O(history) re-matching. Caveats, all pre-existing alarm
      // semantics: an event later reorged out has still alarmed
      // (append-only), a duplicate split across chunks is
      // classified duplicate_* only by the completing poll, and
      // events committed by a previous process are covered early
      // only once this process rescans them — the completing
      // poll's full reconciliation remains the backstop, deduped
      // by the keys recorded here. A broken log chain throws here
      // exactly as on a complete poll (fail closed; the chunk
      // rescans after the operator fixes the log).
      let newAlerts = [];
      if (addedConsumed.length > 0 || addedLaunched.length > 0) {
        const entries = getLogEntries();
        if (!Array.isArray(entries)) {
          fail('invalid_params', 'getLogEntries must return an array');
        }
        const logLength = entries.length;
        const logTip = logLength ? entries[logLength - 1]?.entryHash ?? null : null;
        const verifiedLogPrefix = verifiedPrefixFor(entries);
        const consumedRec = reconcileConsumedEvents(addedConsumed, entries, {
          verifiedLogPrefix,
        });
        const launchedRec = reconcileLaunchedEvents(addedLaunched, entries, {
          chainId,
          permitAddress: permit,
          verifiedLogPrefix,
        });
        newAlerts = [...consumedRec.alerts, ...launchedRec.alerts].map((alert) => ({
          alert,
          key: `${alert.type}:${alert.transactionHash}:${alert.logIndex}`,
        }));
        partialVerifiedPrefix = { length: logLength, tip: logTip };
      }
      // Retry undelivered alerts from earlier chunks and from the
      // last complete poll alongside the new ones, so a handler
      // outage during catch-up does not park alarms until
      // completion either. Dedupe by key against recorded keys
      // (delivered early alerts never re-fire) and within the
      // candidate list itself.
      const alerted = new Set(next.alertedKeys);
      const seenKeys = new Set();
      const pending = [];
      const candidates = [
        ...(reconcileCache?.pending ?? []),
        ...pendingPartialAlerts,
        ...newAlerts,
      ];
      for (const { alert, key } of candidates) {
        if (alerted.has(key) || seenKeys.has(key)) continue;
        seenKeys.add(key);
        if (await deliverAlert(alert)) {
          next.alertedKeys.push(key);
          alerted.add(key);
        } else {
          pending.push({ alert: { ...alert }, key });
        }
      }
      pendingPartialAlerts = pending;
      pendingAlertCount = pending.length;
    }

    // Metadata + index validation, after reconciliation (pass 53,
    // see above). Failure here no longer aborts the poll (pass
    // 59): the scan, checkpoint, consumed events, and alert
    // dedupe keys commit below exactly as on a clean poll, so
    // consumed freshness refreshes and recovery is not stranded;
    // only the launched index is marked incomplete, which gates
    // getLaunched (issuance + GET /tokens) until a later poll
    // completes it. Only missing tokens are fetched, so a heal
    // retries exactly the gap; a complete fill (or a reorg that
    // dropped the offending token above, pruning its metadata)
    // clears the flag at commit. Stopping at the first failure
    // keeps the retry bounded and the disagreement alert
    // one-per-episode; tokens after the failure stay missing and
    // are retried next poll.
    let nextLaunchedIncomplete = false;
    let nextMissingMetadataTokens = [];
    let nextLaunchedIncompleteError = null;
    try {
      for (const event of next.launchedEvents) {
        if (next.metadata[event.token]) continue;
        const nameHex = await ethCallAll(
          { to: event.token, data: NAME_SELECTOR },
          toHex(finalized),
        );
        const symbolHex = await ethCallAll(
          { to: event.token, data: SYMBOL_SELECTOR },
          toHex(finalized),
        );
        next.metadata[event.token] = {
          name: decodeAbiString(nameHex, 'name()'),
          symbol: decodeAbiString(symbolHex, 'symbol()', 256),
        };
        launchedChanged = true;
      }
      nextLaunchedVersion = launchedVersion + (launchedChanged ? 1 : 0);
      // Validates before anything is exposed: an incomplete
      // index must never reach the screen. Skipped only for the
      // exact launched set a previous committed poll (or the
      // state loader) already validated (pass 30); an incomplete
      // commit never records its version as validated (below),
      // so the build is retried until it passes.
      if (nextLaunchedVersion !== indexValidatedVersion) {
        buildLaunchedIndex(next.launchedEvents, next.metadata);
      }
    } catch (err) {
      nextLaunchedVersion = launchedVersion + (launchedChanged ? 1 : 0);
      nextLaunchedIncomplete = true;
      nextMissingMetadataTokens = next.launchedEvents
        .filter((event) => !next.metadata[event.token])
        .map((event) => event.token);
      nextLaunchedIncompleteError = err;
    }
    // Merge alert dedupe keys recorded on the committed state
    // during this poll into `next` (pass 59): fireAlert records
    // a delivered mid-poll key on `state`, which this poll
    // replaces at commit — the walk-back mirror above covers its
    // own key, but a delivered metadata-disagreement key was
    // lost when the incomplete poll committed, re-alerting the
    // same disagreement every poll. Merging here, before the
    // prune below, keeps the prune authoritative for episodes
    // that have cleared.
    {
      const known = new Set(next.alertedKeys);
      for (const key of state.alertedKeys) {
        if (!known.has(key)) next.alertedKeys.push(key);
      }
    }

    if (scannedThrough === null) scannedThrough = finalized; // defensive; start_block_ahead fires first
    if (scannedThrough >= startBlockBig) {
      const hash =
        scannedThrough === finalized
          ? finalizedHashes[0]
          : await blockHashAll(scannedThrough);
      const last = next.checkpoints[next.checkpoints.length - 1];
      if (!last || last.block !== scannedThrough.toString() || last.hash !== hash) {
        next.checkpoints.push({ block: scannedThrough.toString(), hash });
        next.checkpoints = next.checkpoints.slice(-MAX_CHECKPOINT_HISTORY);
      }
    }

    // A complete poll means every mid-poll alert condition has
    // cleared: prune their episode dedupe keys so a new episode
    // alerts again (pass 30). Reconciliation keys are append-only
    // and stay. Legacy volatile keys from before episode dedupe
    // match these prefixes and are pruned here too. A partial
    // catch-up commit must NOT prune (pass 31): the conditions
    // were only checked as far as the chunk reached, and pruning
    // would re-arm an alarm whose episode may still be ongoing
    // past the chunk boundary. One exception since pass 59: a
    // complete-but-incomplete poll has NOT cleared a metadata
    // disagreement, so its dedupe keys stay until a poll
    // completes the index — pruning them would re-alert the same
    // disagreement every poll for as long as it persists.
    if (scanComplete) {
      next.alertedKeys = next.alertedKeys.filter(
        (key) =>
          !MID_POLL_ALERT_PREFIXES.some((prefix) => key.startsWith(prefix)) ||
          (nextLaunchedIncomplete &&
            key.startsWith('provider_metadata_disagreement:')),
      );
    }

    // Finalized re-check before commit (pass 51): everything above
    // was read against the finalized head fixed at poll start, but
    // a reorg landing mid-poll (deep enough to move the finalized
    // block itself, or a provider flipping to a fork) meant the
    // checkpoint/events about to persist described a chain that
    // no longer exists — and once persisted and marked fresh, the
    // orphaned consumed/launched set was served until a later
    // poll's checkpoint check happened to walk it back. Re-read
    // the heads and the hash at the poll's finalized height:
    // legitimate advance (finalized height grew, hash at the old
    // height unchanged — the hash chain makes that cover every
    // scanned block, chunk checkpoints included, since a chunk
    // checkpoint never exceeds this poll's finalized) commits as
    // before; a retreated finalized height or a changed hash at
    // the same height aborts the poll without persisting, and
    // the next poll rescans from the last committed checkpoint
    // (its reorg walk-back then handles the fork properly).
    // Alerts already delivered above may re-fire next poll: their
    // dedupe keys live in `next`, which is discarded — duplicate
    // beats loss, as everywhere in this daemon.
    const recheckHeads = await Promise.all(
      providers.map(async (rpc) =>
        parseQuantity(await rpc('eth_blockNumber', []), 'eth_blockNumber')),
    );
    const recheckFinalized = recheckHeads.map((h) => finalizedThrough(h, confirmations));
    if (
      recheckFinalized.some((f) => f === null) ||
      recheckFinalized.reduce((a, b) => (a < b ? a : b)) < finalized
    ) {
      providerFinalizedHeads = [];
      fail(
        'finalized_reorg',
        `finalized head retreated below ${finalized} during the poll; ` +
        'aborting without persist, next poll rescans',
      );
    }
    if ((await blockHashAll(finalized)) !== finalizedHashes[0]) {
      providerFinalizedHeads = [];
      fail(
        'finalized_reorg',
        `finalized block ${finalized} changed hash during the poll (reorg); ` +
        'aborting without persist, next poll rescans',
      );
    }

    // The pending map is the source of truth (pass 53): it may
    // have changed after `next` was cloned (poll-start retries
    // already synced into `state`, but a mid-poll change would
    // otherwise be overwritten by the clone at commit).
    syncPendingAlerts(next);
    if (statePath) persistIfChanged(next);
    state = next;
    eventsVersion = nextEventsVersion;
    launchedVersion = nextLaunchedVersion;
    // Incomplete commit (pass 59): the index was not validated,
    // so its version must not be recorded as validated — the
    // next poll retries the fill/build — and any cached index
    // from a previous complete set is dropped, never served
    // behind the incomplete gate.
    if (nextLaunchedIncomplete) {
      launchedCache = null;
    } else {
      indexValidatedVersion = nextLaunchedVersion;
    }
    launchedIncomplete = nextLaunchedIncomplete;
    missingMetadataTokens = nextMissingMetadataTokens;
    launchedIncompleteError = nextLaunchedIncompleteError;
    if (pendingReconcileCache) reconcileCache = pendingReconcileCache;
    // The merged pending set is committed now (pass 54): the
    // partial list it superseded can finally be dropped.
    if (partialAlertsSuperseded) pendingPartialAlerts = [];
    // Undelivered mid-poll keys clear only on a complete poll,
    // mirroring the alertedKeys prune above (pass 31).
    // Pass 52: undelivered mid-poll alerts are NOT cleared on a
    // complete poll; they retry at the next poll's start until
    // delivered (see pendingMidPollAlerts).
    // Range recovery (pass 30): halving was permanent, so one
    // transient eth_getLogs error shrank every later scan (a few
    // errors pinned the daemon at 1-block ranges, thousands of
    // sequential RPCs to catch up). Grow back toward maxRange
    // after a poll that needed no halving; a provider with a real
    // range cap re-halves, costing one failed call per growth.
    if (!rangeHalvedThisPoll) {
      rangeSize = Math.min(maxRange, rangeSize * 2);
    }
    if (!scanComplete) {
      // Partial catch-up commit (pass 31): progress is durable
      // above, but the consumed set / index are still incomplete,
      // so the freshness gate must stay closed — including when
      // this daemon was fresh before falling behind (provider lag
      // recovery jumping the finalized head past one chunk).
      // Clearing every freshness input, rather than merely not
      // refreshing them, closes the gate immediately instead of
      // serving the partial set until the staleness bound ages
      // out. finalizedBlock keeps naming the last COMPLETE scan.
      catchingUp = true;
      catchUpTargetBlock = finalized.toString();
      providerFinalizedHeads = [];
      finalizedBlockTimestampMs = null;
      lastFinalizedScannedAtMs = null;
      lastError = null;
      return status();
    }
    catchingUp = false;
    catchUpTargetBlock = null;
    providerFinalizedHeads = finalizedHashes;
    finalizedBlock = finalized;
    finalizedBlockTimestampMs = finalizedTimestamps[0];
    lastFinalizedScannedAtMs = nowMs();
    lastError = null;
    return status();
  }

  /// Attempt one delivery. True only if a handler accepted the
  /// alert; sync throws and async rejections both count as not
  /// delivered (an unhandled rejection from an async webhook
  /// handler must never take the process down). No handler = not
  /// delivered, so the alarm is not deduped away unseen.
  async function deliverAlert(alert) {
    if (!onAlert) return false;
    try {
      // Time-bounded like provider calls (pass 25): a hung handler
      // (dead webhook socket, stuck queue) wedged the in-flight
      // poll forever — pollOnce kept returning the stuck promise,
      // so the daemon could never recover even after the handler's
      // backend came back, exactly the pass-15 RPC failure mode.
      // A timeout counts as not delivered, so the alert retries
      // next poll; if the original attempt later succeeds anyway,
      // the retry is a duplicate, which at-least-once allows. The
      // catch attached to the attempt keeps a late rejection from
      // becoming an unhandled rejection after the race is lost.
      // The handler gets a copy (pass 35): it used to receive the
      // caller's object, so a handler that mutated the alert and
      // then threw left the mutation in the pending retry — the
      // redelivered compromise alarm carried the handler's edited
      // type/fields under the original dedupe key. Array fields
      // (provider head lists) are sliced for the same reason: one
      // alert shares its array with the freshness inputs.
      const copy = { ...alert };
      for (const [key, value] of Object.entries(copy)) {
        if (Array.isArray(value)) copy[key] = [...value];
      }
      const attempt = Promise.resolve().then(() => onAlert(copy));
      attempt.catch(() => {});
      let timer;
      try {
        await Promise.race([
          attempt,
          new Promise((_, reject) => {
            timer = setTimeout(
              () => reject(new Error(`alert delivery timed out after ${alertTimeoutMs}ms`)),
              alertTimeoutMs,
            );
          }),
        ]);
      } finally {
        clearTimeout(timer);
      }
      lastAlertError = null;
      return true;
    } catch (err) {
      lastAlertError = err || new Error('alert handler failed');
      return false;
    }
  }

  /// Mid-poll alarms (provider disagreement, unrecoverable reorg):
  /// same at-least-once rule — dedupe key recorded and persisted
  /// only after successful delivery.
  async function fireAlert(alert, dedupeKey) {
    if (state.alertedKeys.includes(dedupeKey)) {
      if (pendingMidPollAlerts.delete(dedupeKey) && statePath) {
        syncPendingAlerts(state);
        try {
          persistIfChanged(state);
        } catch { /* in-memory copy already dropped; restart re-checks the key */ }
      }
      return;
    }
    if (!(await deliverAlert(alert))) {
      // Retain the payload for retry (pass 52), keyed so status
      // counts distinct undelivered alarms, not per-poll retries
      // (pass 15). Copy: the handler saw the original. Persist
      // it too (pass 53), best-effort: a persist failure must not
      // mask the poll failure this alarm accompanies, and the
      // in-memory copy still retries while the process lives.
      // Bound the retained set (pass 53): episode keys keep this
      // to a handful in practice, but a varying key (checkpoint
      // reorg block:hash) under a permanently down handler must
      // not grow past what the state loader accepts — dropping
      // the oldest undelivered alarm beats bricking restart.
      if (!pendingMidPollAlerts.has(dedupeKey) && pendingMidPollAlerts.size >= 1024) {
        pendingMidPollAlerts.delete(pendingMidPollAlerts.keys().next().value);
      }
      pendingMidPollAlerts.set(dedupeKey, structuredClone(alert));
      if (statePath) {
        syncPendingAlerts(state);
        try {
          persistIfChanged(state);
        } catch { /* retained in memory; next change re-persists */ }
      }
      return;
    }
    pendingMidPollAlerts.delete(dedupeKey);
    state.alertedKeys.push(dedupeKey);
    if (statePath) {
      syncPendingAlerts(state);
      try {
        persistIfChanged(state);
      } catch {
        // Delivered but the dedupe key is not durable; a restart
        // may re-fire it. Duplicate beats loss.
      }
    }
  }

  // Error text for status() (pass 35): provider/handler code can
  // throw non-Errors (status read "error: undefined", lastAlertError
  // read undefined) or megabyte messages (unbounded status/log
  // amplification, cf. pass 30). Normalize and cap; the raw error
  // still reaches onError unchanged.
  function errorText(err) {
    const raw =
      err instanceof Error ? err.message
      : typeof err === 'string' ? err
      : 'unknown error';
    return raw.slice(0, 500);
  }

  function status() {
    const cp = checkpoint();
    const fresh = freshness();
    return Object.freeze({
      chainId,
      permitAddress: permit,
      launchpadAddress: launchpad,
      checkpointBlock: cp ? cp.block : null,
      checkpointHash: cp ? cp.hash : null,
      consumedCount: state.consumedEvents.length,
      launchedCount: state.launchedEvents.length,
      providers: rpcs.length,
      finalizedBlock: finalizedBlock === null ? null : finalizedBlock.toString(),
      catchingUp,
      catchUpTargetBlock,
      // Split-gate visibility (pass 59): consumedFresh is what
      // recovery needs, launchedFresh what issuance needs; they
      // differ exactly while the index is incomplete. The poll
      // itself succeeds in that state, so lastError stays null
      // and launchedIncompleteReason carries the cause.
      launchedIncomplete,
      missingMetadataCount: missingMetadataTokens.length,
      launchedIncompleteReason: launchedIncompleteError
        ? errorText(launchedIncompleteError)
        : null,
      consumedFresh: fresh.ok,
      launchedFresh: fresh.ok && !launchedIncomplete,
      finalizedBlockTimestampMs,
      lastFinalizedScannedAtMs,
      fresh,
      lastError: lastError
        ? `${typeof lastError.code === 'string' ? lastError.code : 'error'}: ${errorText(lastError)}`
        : null,
      lastAlertError: lastAlertError ? errorText(lastAlertError) : null,
      pendingAlerts: pendingAlertCount + pendingMidPollAlerts.size,
    });
  }

  /// One poll; concurrent calls share the in-flight poll. Rejects on
  /// failure (lastError recorded, freshness ages/pauses per rules).
  function pollOnce() {
    if (inFlight) return inFlight;
    inFlight = doPoll()
      .catch((err) => {
        lastError = err || new Error('poll failed');
        if (onError) {
          try {
            onError(err);
          } catch {
            /* operator callback must not break the loop */
          }
        }
        throw err;
      })
      .finally(() => {
        inFlight = null;
      });
    return inFlight;
  }

  /// Poll now and then every intervalMs. Errors are recorded and
  /// reported via onError; the loop keeps trying (resuming is
  /// automatic once the reader is fresh and consistent again).
  let catchUpTimer = null;
  function start(intervalMs = 15_000) {
    // start(0) clamped to a 1ms interval and hammered every
    // provider (pass 17); polling faster than 1s buys nothing at
    // 15 confirmations of finality.
    if (!Number.isSafeInteger(intervalMs) || intervalMs < 1000 || intervalMs > 2 ** 31 - 1) {
      throw new TypeError('intervalMs must be an integer in [1000, 2^31-1]');
    }
    if (timer) return;
    const tick = () => {
      pollOnce()
        .then((s) => {
          // Catch-up chunks re-poll immediately (pass 31):
          // waiting the full interval per chunk would stretch a
          // long backlog over interval × chunks with the gate
          // closed throughout. The guard keeps the interval tick
          // and the catch-up chain from scheduling duplicates;
          // stop() cancels a pending immediate tick.
          if (s.catchingUp && timer && catchUpTimer === null) {
            catchUpTimer = setTimeout(() => {
              catchUpTimer = null;
              tick();
            }, 0);
            catchUpTimer.unref?.();
          }
        })
        .catch(() => {});
    };
    tick();
    timer = setInterval(tick, intervalMs);
    timer.unref?.();
  }

  function stop() {
    if (timer) clearInterval(timer);
    timer = null;
    if (catchUpTimer) clearTimeout(catchUpTimer);
    catchUpTimer = null;
  }

  /// Signer-policy consumed set. Throws stale_reader when the
  /// freshness gate is closed (API maps to 503). Cached by
  /// eventsVersion and read-only (pass 29/53, see ReadOnlySet):
  /// the same instance is served until a poll commits a changed
  /// event set.
  function getConsumed() {
    gateConsumed();
    if (consumedCache && consumedCache.version === eventsVersion) return consumedCache.set;
    const set = new ReadOnlySet(state.consumedEvents.map((e) => e.consumedKey));
    consumedCache = { version: eventsVersion, set };
    return set;
  }

  /// Screening index (buildLaunchedIndex shape). Freshness gate
  /// plus the incomplete-index gate (pass 59), cached by
  /// launchedVersion.
  function getLaunched() {
    gateLaunched();
    if (launchedCache && launchedCache.version === launchedVersion) return launchedCache.index;
    const index = buildLaunchedIndex(state.launchedEvents, state.metadata);
    launchedCache = { version: launchedVersion, index };
    return index;
  }

  return Object.freeze({ pollOnce, start, stop, status, getConsumed, getLaunched });
}
