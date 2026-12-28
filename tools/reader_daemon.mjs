// Reader polling daemon (item 2): RPC wiring for the two pure cores.
//
// consumed_nonce_reader.mjs and launched_token_index.mjs are pure
// decode/reconcile/index functions; this module is the process-side
// wiring docs/CONSUMED_NONCE_READER.md specifies, feeding
// createPermitService's required getConsumed/getLaunched:
//
//   eth_blockNumber (every provider) -> finalized head (head - N)
//     -> finalized-hash agreement across providers
//     -> bounded eth_getLogs ranges from the persisted checkpoint
//        (PermitConsumed on the permit contract, Launched on the
//        launchpad), strict-decoded by the cores
//     -> eth_call name()/symbol() for newly launched tokens
//     -> reconcile both event streams against the issuance log
//        (compromise alarms via onAlert, each fired once)
//     -> persist state atomically, only then expose it
//
// Fail-closed rules, deliberate:
// - getConsumed/getLaunched throw until a finalized scan has
//   completed, and again once the last scan is older than the
//   staleness bound (evaluateFreshness) — the API maps that to 503
//   upstream_unavailable instead of guessing chain state.
// - Providers disagreeing on the finalized head hash, a chain-id
//   mismatch, or a checkpoint reorg deeper than the stored
//   checkpoint history pause issuance immediately (freshness gate
//   cleared), not just by ageing out.
// - State (checkpoint block+hash, decoded events, token metadata,
//   fired-alert keys) is written temp-then-rename + fsync before
//   the in-memory copy advances; a persist failure leaves the old
//   checkpoint in place and the range is simply re-scanned.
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
// onAlert (channel still CC's call); a throwing onAlert is recorded
// in status, never crashes the poll loop.

import {
  existsSync,
  fsyncSync,
  openSync,
  closeSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from 'node:fs';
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

export const READER_STATE_FORMAT = 'pqlaunch-reader-state';
export const READER_STATE_VERSION = 1;
// Proposed in docs/CONSUMED_NONCE_READER.md, CC to confirm; both are
// constructor parameters, these are only the defaults.
export const DEFAULT_CONFIRMATIONS = 15;
export const DEFAULT_STALENESS_BOUND_MS = 5 * 60 * 1000;
const MAX_CHECKPOINT_HISTORY = 128;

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

const HEX_ADDR = /^0x[0-9a-fA-F]{40}$/;
const HEX32 = /^0x[0-9a-fA-F]{64}$/;

function normalizeAddress(value, field) {
  if (typeof value !== 'string' || !HEX_ADDR.test(value)) {
    fail('invalid_params', `${field} must be a 20-byte hex address`);
  }
  return value.toLowerCase();
}

function parseQuantity(value, field) {
  if (typeof value === 'string' && /^0x[0-9a-fA-F]+$/.test(value)) {
    return BigInt(value);
  }
  fail('rpc_error', `${field} must be a 0x-hex quantity, got ${JSON.stringify(value)}`);
}

const toHex = (n) => '0x' + n.toString(16);

/// Zero-dependency JSON-RPC client: returns async (method, params).
/// Validates the envelope; RPC errors and HTTP failures throw with
/// the provider's message (operator-facing only, never served).
export function createJsonRpcClient(url, { fetchImpl = fetch, timeoutMs = 15_000 } = {}) {
  if (typeof url !== 'string' || !/^https?:\/\//.test(url)) {
    throw new TypeError('url must be an http(s) JSON-RPC endpoint');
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
      });
    } catch (err) {
      fail('rpc_error', `${method} request failed: ${err.message}`);
    }
    if (!res.ok) fail('rpc_error', `${method} HTTP ${res.status}`);
    let payload;
    try {
      payload = await res.json();
    } catch {
      fail('rpc_error', `${method} returned non-JSON`);
    }
    if (payload === null || typeof payload !== 'object' || payload.id !== id) {
      fail('rpc_error', `${method} returned a mismatched response id`);
    }
    if (payload.error) {
      fail('rpc_error', `${method} RPC error: ${payload.error.message ?? 'unknown'}`);
    }
    if (!('result' in payload)) fail('rpc_error', `${method} returned no result`);
    return payload.result;
  };
}

function emptyState(chainId, permitAddress, launchpadAddress) {
  return {
    format: READER_STATE_FORMAT,
    version: READER_STATE_VERSION,
    chainId,
    permitAddress,
    launchpadAddress,
    checkpoints: [], // [{ block: string, hash }], newest last
    consumedEvents: [],
    launchedEvents: [],
    metadata: {}, // token -> { name, symbol }
    alertedKeys: [],
  };
}

function loadState(statePath, chainId, permitAddress, launchpadAddress) {
  if (!statePath || !existsSync(statePath)) {
    return emptyState(chainId, permitAddress, launchpadAddress);
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(statePath, 'utf8'));
  } catch {
    fail('invalid_state', `reader state at ${statePath} is not valid JSON; refusing to guess`);
  }
  if (
    parsed?.format !== READER_STATE_FORMAT ||
    parsed?.version !== READER_STATE_VERSION ||
    !Array.isArray(parsed.checkpoints) ||
    !Array.isArray(parsed.consumedEvents) ||
    !Array.isArray(parsed.launchedEvents) ||
    parsed.metadata === null ||
    typeof parsed.metadata !== 'object' ||
    !Array.isArray(parsed.alertedKeys)
  ) {
    fail('invalid_state', `reader state at ${statePath} has an unrecognized shape`);
  }
  if (
    parsed.chainId !== chainId ||
    parsed.permitAddress !== permitAddress ||
    parsed.launchpadAddress !== launchpadAddress
  ) {
    fail(
      'invalid_state',
      'reader state belongs to a different deployment namespace; refusing to reuse it',
    );
  }
  for (const cp of parsed.checkpoints) {
    if (!/^[0-9]+$/.test(cp?.block ?? '') || !HEX32.test(cp?.hash ?? '')) {
      fail('invalid_state', 'reader state checkpoint is malformed');
    }
  }
  // Re-validate the event history through the cores: duplicate
  // consumed keys or an unbuildable launched index mean the file
  // was tampered with or corrupted, and serving it would poison
  // signer policy.
  const keys = new Set();
  for (const e of parsed.consumedEvents) {
    if (typeof e?.consumedKey !== 'string' || keys.has(e.consumedKey)) {
      fail('invalid_state', 'reader state has duplicate/malformed consumed events');
    }
    keys.add(e.consumedKey);
  }
  buildLaunchedIndex(parsed.launchedEvents, parsed.metadata);
  return parsed;
}

function persistState(statePath, state) {
  const tmp = `${statePath}.tmp`;
  writeFileSync(tmp, JSON.stringify(state));
  const fd = openSync(tmp, 'r');
  try {
    fsyncSync(fd);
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
/// launchpadAddress, startBlock (deploy block; scanning never
/// guesses), rpcs (non-empty array of (method, params) functions —
/// one entry is a recorded single-provider trust assumption).
/// Optional: statePath (omit = in-memory only, rescan from
/// startBlock on restart), confirmations, stalenessBoundMs,
/// maxRange, getLogEntries() -> issuance-log entries for
/// reconciliation (omit = no compromise alarms; production wires
/// the log store), onAlert(alert), onError(err), nowMs().
export function createReaderDaemon({
  chainId,
  permitAddress,
  launchpadAddress,
  startBlock,
  rpcs,
  statePath = null,
  confirmations = DEFAULT_CONFIRMATIONS,
  stalenessBoundMs = DEFAULT_STALENESS_BOUND_MS,
  maxRange = 2000,
  getLogEntries = null,
  onAlert = null,
  onError = null,
  nowMs = () => Date.now(),
} = {}) {
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new TypeError('chainId must be a positive integer');
  }
  const permit = normalizeAddress(permitAddress, 'permitAddress');
  const launchpad = normalizeAddress(launchpadAddress, 'launchpadAddress');
  if (startBlock === null || startBlock === undefined) {
    throw new TypeError('startBlock is required (deploy block; never scan from genesis/head)');
  }
  const startBlockBig = BigInt(startBlock);
  if (startBlockBig < 0n) throw new TypeError('startBlock must be non-negative');
  if (!Array.isArray(rpcs) || rpcs.length === 0 || rpcs.some((r) => typeof r !== 'function')) {
    throw new TypeError('rpcs must be a non-empty array of (method, params) functions');
  }
  if (!Number.isSafeInteger(confirmations) || confirmations < 0) {
    throw new TypeError('confirmations must be a non-negative integer');
  }
  if (!Number.isFinite(stalenessBoundMs) || stalenessBoundMs <= 0) {
    throw new TypeError('stalenessBoundMs must be positive');
  }
  if (!Number.isSafeInteger(maxRange) || maxRange <= 0) {
    throw new TypeError('maxRange must be a positive integer');
  }
  if (getLogEntries !== null && typeof getLogEntries !== 'function') {
    throw new TypeError('getLogEntries must be a function or null');
  }

  let state = loadState(statePath, chainId, permit, launchpad);
  let lastFinalizedScannedAtMs = null;
  let providerFinalizedHeads = [];
  let lastError = null;
  let lastAlertError = null;
  let rangeSize = maxRange;
  let inFlight = null;
  let timer = null;
  const chainVerified = new Set(); // rpc indexes whose eth_chainId matched

  const checkpoint = () =>
    state.checkpoints.length ? state.checkpoints[state.checkpoints.length - 1] : null;

  function freshness() {
    return evaluateFreshness({
      nowMs: nowMs(),
      lastFinalizedScannedAtMs,
      stalenessBoundMs,
      providerFinalizedHeads,
    });
  }

  function gate() {
    const fresh = freshness();
    if (!fresh.ok) {
      fail('stale_reader', `reader not fresh: ${fresh.reasons.join('; ')}`);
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
    if (typeof block.hash !== 'string' || !HEX32.test(block.hash)) {
      fail('rpc_error', `malformed block hash at ${blockNumber}`);
    }
    return block.hash.toLowerCase();
  }

  // eth_getLogs with range halving: providers cap ranges differently;
  // halve on RPC error down to a single block, never retry the
  // identical failing range forever. Decode errors are not retried.
  async function getLogs(rpc, address, topic0, fromBlock, toBlock) {
    let end = toBlock;
    for (;;) {
      try {
        const logs = await rpc('eth_getLogs', [
          { address, topics: [topic0], fromBlock: toHex(fromBlock), toBlock: toHex(end) },
        ]);
        if (!Array.isArray(logs)) fail('rpc_error', 'eth_getLogs did not return an array');
        return { logs, scannedTo: end };
      } catch (err) {
        const size = end - fromBlock + 1n;
        if (size <= 1n) throw err;
        end = fromBlock + size / 2n - 1n;
        rangeSize = Math.max(1, Math.floor(rangeSize / 2));
      }
    }
  }

  async function doPoll() {
    // Chain identity per provider, once.
    for (let i = 0; i < rpcs.length; i++) {
      if (chainVerified.has(i)) continue;
      const seen = parseQuantity(await rpcs[i]('eth_chainId', []), 'eth_chainId');
      if (seen !== BigInt(chainId)) {
        providerFinalizedHeads = [];
        fail('chain_mismatch', `provider ${i} is on chain ${seen}, expected ${chainId}`);
      }
      chainVerified.add(i);
    }

    const heads = await Promise.all(
      rpcs.map(async (rpc) => parseQuantity(await rpc('eth_blockNumber', []), 'eth_blockNumber')),
    );
    const finalizedCandidates = heads.map((h) => finalizedThrough(h, confirmations));
    if (finalizedCandidates.some((f) => f === null)) {
      fail('rpc_error', 'chain shorter than confirmation depth; nothing finalized yet');
    }
    const finalized = finalizedCandidates.reduce((a, b) => (a < b ? a : b));
    const finalizedHashes = await Promise.all(rpcs.map((rpc) => blockHash(rpc, finalized)));
    if (new Set(finalizedHashes).size > 1) {
      providerFinalizedHeads = finalizedHashes;
      const alert = {
        type: 'provider_disagreement',
        chainId,
        finalizedBlock: finalized.toString(),
        providerFinalizedHeads: finalizedHashes,
      };
      fireAlert(alert, `provider_disagreement:${finalized}:${finalizedHashes.join(',')}`);
      fail('provider_disagreement', 'providers disagree on the finalized head hash');
    }
    const rpc = rpcs[0];

    // Work on a copy; commit only after durable persist.
    const next = structuredClone(state);
    const cp = next.checkpoints.length ? next.checkpoints[next.checkpoints.length - 1] : null;
    if (cp && BigInt(cp.block) > finalized) {
      providerFinalizedHeads = [];
      fail('checkpoint_ahead', `checkpoint ${cp.block} is ahead of finalized ${finalized}`);
    }
    if (cp) {
      const canonical =
        BigInt(cp.block) === finalized ? finalizedHashes[0] : await blockHash(rpc, BigInt(cp.block));
      if (canonical !== cp.hash) {
        // Reorg: walk back through stored checkpoints.
        let ancestor = null;
        for (let i = next.checkpoints.length - 1; i >= 0; i--) {
          const candidate = next.checkpoints[i];
          if ((await blockHash(rpc, BigInt(candidate.block))) === candidate.hash) {
            ancestor = i;
            break;
          }
        }
        if (ancestor === null) {
          providerFinalizedHeads = [];
          fireAlert(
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
        next.consumedEvents = next.consumedEvents.filter(
          (e) => BigInt(e.blockNumber) <= keepThrough,
        );
        next.launchedEvents = next.launchedEvents.filter(
          (e) => BigInt(e.blockNumber) <= keepThrough,
        );
        const liveTokens = new Set(next.launchedEvents.map((e) => e.token));
        for (const token of Object.keys(next.metadata)) {
          if (!liveTokens.has(token)) delete next.metadata[token];
        }
        // alertedKeys deliberately kept: alarms are append-only.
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
    for (;;) {
      const range = nextScanRange({
        checkpointBlock: scannedThrough,
        startBlock: startBlockBig,
        finalizedHead: finalized,
        maxRange: rangeSize,
      });
      if (!range) break;
      const consumed = await getLogs(rpc, permit, PERMIT_CONSUMED_TOPIC0, range.fromBlock, range.toBlock);
      const launched = await getLogs(rpc, launchpad, LAUNCHED_TOPIC0, range.fromBlock, range.toBlock);
      // The two filters may have halved independently; only advance
      // through blocks both actually scanned.
      const scannedTo =
        consumed.scannedTo < launched.scannedTo ? consumed.scannedTo : launched.scannedTo;
      for (const log of consumed.logs) {
        const event = decodePermitConsumedLog(log, { chainId, permitAddress: permit });
        if (BigInt(event.blockNumber) > scannedTo) continue; // re-fetched next range
        const id = `${event.transactionHash}:${event.logIndex}`;
        if (seenConsumed.has(id)) fail('duplicate_event', `duplicate PermitConsumed log ${id}`);
        seenConsumed.add(id);
        next.consumedEvents.push(event);
      }
      for (const log of launched.logs) {
        const event = decodeLaunchedLog(log, { chainId, launchpadAddress: launchpad });
        if (BigInt(event.blockNumber) > scannedTo) continue;
        const id = `${event.transactionHash}:${event.logIndex}`;
        if (seenLaunched.has(id)) fail('duplicate_event', `duplicate Launched log ${id}`);
        seenLaunched.add(id);
        next.launchedEvents.push(event);
      }
      scannedThrough = scannedTo;
      if (scannedTo >= finalized) break;
    }

    // Metadata for tokens we have not read yet, at the finalized
    // block (the token exists there by construction).
    for (const event of next.launchedEvents) {
      if (next.metadata[event.token]) continue;
      const nameHex = await rpc('eth_call', [
        { to: event.token, data: NAME_SELECTOR },
        toHex(finalized),
      ]);
      const symbolHex = await rpc('eth_call', [
        { to: event.token, data: SYMBOL_SELECTOR },
        toHex(finalized),
      ]);
      next.metadata[event.token] = {
        name: decodeAbiString(nameHex, 'name()'),
        symbol: decodeAbiString(symbolHex, 'symbol()'),
      };
    }
    // Aborts on missing metadata / duplicates before anything is
    // exposed: an incomplete index must never reach the screen.
    buildLaunchedIndex(next.launchedEvents, next.metadata);

    // Reconciliation alarms (compromise detection), each once.
    const newAlerts = [];
    if (getLogEntries) {
      const entries = getLogEntries();
      const consumedRec = reconcileConsumedEvents(next.consumedEvents, entries);
      const launchedRec = reconcileLaunchedEvents(next.launchedEvents, entries, {
        chainId,
        permitAddress: permit,
      });
      for (const alert of [...consumedRec.alerts, ...launchedRec.alerts]) {
        const key = `${alert.type}:${alert.transactionHash}:${alert.logIndex}`;
        if (!next.alertedKeys.includes(key)) {
          next.alertedKeys.push(key);
          newAlerts.push(alert);
        }
      }
    }

    if (scannedThrough === null) scannedThrough = finalized; // startBlock beyond finalized
    if (scannedThrough >= startBlockBig) {
      const hash =
        scannedThrough === finalized
          ? finalizedHashes[0]
          : await blockHash(rpc, scannedThrough);
      const last = next.checkpoints[next.checkpoints.length - 1];
      if (!last || last.block !== scannedThrough.toString() || last.hash !== hash) {
        next.checkpoints.push({ block: scannedThrough.toString(), hash });
        next.checkpoints = next.checkpoints.slice(-MAX_CHECKPOINT_HISTORY);
      }
    }

    if (statePath) persistState(statePath, next);
    state = next;
    providerFinalizedHeads = finalizedHashes;
    lastFinalizedScannedAtMs = nowMs();
    lastError = null;
    for (const alert of newAlerts) fireAlert(alert, null);
    return status();
  }

  function fireAlert(alert, dedupeKey) {
    if (dedupeKey) {
      if (state.alertedKeys.includes(dedupeKey)) return;
      state.alertedKeys.push(dedupeKey);
      if (statePath) {
        try {
          persistState(statePath, state);
        } catch {
          // Alert still fires; a restart may re-fire it. Never let
          // persistence of the dedupe key suppress the alarm.
        }
      }
    }
    if (!onAlert) return;
    try {
      onAlert(alert);
    } catch (err) {
      lastAlertError = err;
    }
  }

  function status() {
    const cp = checkpoint();
    return Object.freeze({
      chainId,
      permitAddress: permit,
      launchpadAddress: launchpad,
      checkpointBlock: cp ? cp.block : null,
      checkpointHash: cp ? cp.hash : null,
      consumedCount: state.consumedEvents.length,
      launchedCount: state.launchedEvents.length,
      providers: rpcs.length,
      lastFinalizedScannedAtMs,
      fresh: freshness(),
      lastError: lastError ? `${lastError.code ?? 'error'}: ${lastError.message}` : null,
      lastAlertError: lastAlertError ? lastAlertError.message : null,
    });
  }

  /// One poll; concurrent calls share the in-flight poll. Rejects on
  /// failure (lastError recorded, freshness ages/pauses per rules).
  function pollOnce() {
    if (inFlight) return inFlight;
    inFlight = doPoll()
      .catch((err) => {
        lastError = err;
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
  function start(intervalMs = 15_000) {
    if (timer) return;
    const tick = () => pollOnce().catch(() => {});
    tick();
    timer = setInterval(tick, intervalMs);
    timer.unref?.();
  }

  function stop() {
    if (timer) clearInterval(timer);
    timer = null;
  }

  /// Signer-policy consumed set. Throws stale_reader when the
  /// freshness gate is closed (API maps to 503).
  function getConsumed() {
    gate();
    return new Set(state.consumedEvents.map((e) => e.consumedKey));
  }

  /// Screening index (buildLaunchedIndex shape). Same gate.
  function getLaunched() {
    gate();
    return buildLaunchedIndex(state.launchedEvents, state.metadata);
  }

  return Object.freeze({ pollOnce, start, stop, status, getConsumed, getLaunched });
}
