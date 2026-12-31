// Consumed-nonce reader core (item 2): decode + reconcile + freshness.
//
// Pure functions only — no network, no filesystem, no key material.
// The polling daemon (RPC eth_getLogs, checkpoint persistence, alert
// delivery) lives in reader_daemon.mjs; this module is the part that
// must be right regardless of that wiring, per
// docs/CONSUMED_NONCE_READER.md:
//
//  1. Decoding is strict. RPC output is untrusted input; a malformed
//     log from a watched contract raises a decode error (operator
//     alert) instead of being skipped, because it means the ABI or
//     the endpoint is not what we think it is.
//  2. Reconciliation is the compromise alarm: a finalized
//     PermitConsumed event with no matching issuance-log entry, or
//     with a different params hash / expiry, means a signature was
//     consumed that the signer never logged. Duplicate consumption
//     is impossible on chain, so seeing it means endpoint/decoder
//     corruption. Both are alerts, never silently absorbed.
//  3. Freshness fails closed: stale reader or disagreeing providers
//     pause issuance rather than guessing consumed-state.

import { keccak256, bytesToHex } from './keccak.mjs';
import { consumedKey, verifyIssuanceLog } from './permit_signer.mjs';

const utf8 = (s) => new TextEncoder().encode(s);

export const PERMIT_CONSUMED_SIGNATURE =
  'PermitConsumed(address,bytes32,uint256,uint256)';

// Computed from the canonical signature, never hard-coded, so a
// signature change cannot silently desync the eth_getLogs filter.
export const PERMIT_CONSUMED_TOPIC0 = bytesToHex(
  keccak256(utf8(PERMIT_CONSUMED_SIGNATURE)),
);

export class ConsumedReaderError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ConsumedReaderError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new ConsumedReaderError(code, message);
}

const HEX_ADDR = /^0x[0-9a-fA-F]{40}$/;
const HEX32 = /^0x[0-9a-fA-F]{64}$/;

function normalizeAddress(value, field) {
  if (typeof value !== 'string' || !HEX_ADDR.test(value)) {
    fail('decode_error', `${field} must be a 20-byte hex address`);
  }
  return value.toLowerCase();
}

// JSON-RPC quantities arrive as 0x-hex strings; accept BigInt / safe
// integer too so tests and in-process callers need no encoding step.
const UINT256_MAX = (1n << 256n) - 1n;
const UINT64_MAX = (1n << 64n) - 1n;

function toBigInt(value, field) {
  // Every quantity here is a block number / log index / head and
  // fits uint64 (pass 28): a larger value persisted into reader
  // state as a decimal the state loader refuses, bricking restart
  // in a rescan loop. Cap the value, not just the hex width.
  if (typeof value === 'bigint' && value >= 0n && value <= UINT64_MAX) return value;
  if (Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  // Cap hex width before BigInt() (pass 23): every quantity here
  // (block number, log index, head) fits uint256 at most, and an
  // unbounded hex string from a hostile endpoint is a CPU sink
  // that also persists into reader state the loader then refuses.
  if (typeof value === 'string' && value.length <= 66 &&
      /^0x[0-9a-fA-F]+$/.test(value)) {
    const parsed = BigInt(value);
    if (parsed <= UINT64_MAX) return parsed;
  }
  fail('decode_error', `${field} must be a non-negative quantity`);
}

/// Decode one raw eth_getLogs entry for a watched deployment.
/// `log` is the JSON-RPC shape: { address, topics, data, blockNumber,
/// blockHash, transactionHash, logIndex, removed }.
/// Returns a normalized event; throws ConsumedReaderError with code
/// 'decode_error' on anything malformed or not from this deployment.
/// Removed (reorged-out) logs are rejected the same way: callers must
/// handle reorgs via checkpoint walk-back, not feed orphaned events
/// into reconciliation.
export function decodePermitConsumedLog(log, options) {
  const { chainId, permitAddress } = options ?? {};
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    fail('invalid_params', 'chainId must be a positive integer');
  }
  const permit = normalizeAddress(permitAddress, 'permitAddress');
  if (log === null || typeof log !== 'object') {
    fail('decode_error', 'log must be an object');
  }
  // Pass 36: only === true was rejected, so removed: 1 / "true"
  // from a hostile or confused endpoint entered reconciliation as
  // a live event. The field is boolean in JSON-RPC; anything else
  // present is malformed.
  if (log.removed !== undefined && typeof log.removed !== 'boolean') {
    fail('decode_error', 'log.removed must be a boolean');
  }
  if (log.removed === true) {
    fail('decode_error', 'removed (reorged-out) log must not be reconciled');
  }
  if (normalizeAddress(log.address, 'log.address') !== permit) {
    fail('decode_error', 'log address does not match watched permit contract');
  }
  if (!Array.isArray(log.topics) || log.topics.length !== 3) {
    fail('decode_error', 'PermitConsumed log must have exactly 3 topics');
  }
  // Index loop, not .map (pass 36): a sparse topics array skips
  // holes in .map, leaving undefined topics that crashed with a
  // raw TypeError instead of the coded decode_error.
  const topics = [];
  for (let i = 0; i < log.topics.length; i++) {
    const t = log.topics[i];
    if (typeof t !== 'string' || !HEX32.test(t)) {
      fail('decode_error', `topics[${i}] must be a 32-byte hex word`);
    }
    topics.push(t.toLowerCase());
  }
  const [topic0, launcherTopic, paramsHashTopic] = topics;
  if (topic0 !== PERMIT_CONSUMED_TOPIC0) {
    fail('decode_error', 'topic0 is not PermitConsumed');
  }
  // Indexed address: high 12 bytes must be zero padding. Non-zero
  // padding means this is not a well-formed ABI encoding of an
  // address, whatever the low 20 bytes claim.
  if (!launcherTopic.startsWith('0x' + '00'.repeat(12))) {
    fail('decode_error', 'launcher topic has non-zero address padding');
  }
  const launcher = '0x' + launcherTopic.slice(26);
  if (typeof log.data !== 'string' || !/^0x[0-9a-fA-F]{128}$/.test(log.data)) {
    fail('decode_error', 'data must be exactly two 32-byte words (nonce, expiry)');
  }
  const nonce = BigInt('0x' + log.data.slice(2, 66));
  const expiry = BigInt('0x' + log.data.slice(66, 130));
  const blockNumber = toBigInt(log.blockNumber, 'log.blockNumber');
  const logIndex = toBigInt(log.logIndex, 'log.logIndex');
  if (typeof log.transactionHash !== 'string' || !HEX32.test(log.transactionHash)) {
    fail('decode_error', 'transactionHash must be a 32-byte hex word');
  }
  if (typeof log.blockHash !== 'string' || !HEX32.test(log.blockHash)) {
    fail('decode_error', 'blockHash must be a 32-byte hex word');
  }
  return {
    chainId,
    permitAddress: permit,
    launcher,
    launchParamsHash: paramsHashTopic,
    nonce: nonce.toString(),
    expiry: expiry.toString(),
    blockNumber: blockNumber.toString(),
    blockHash: log.blockHash.toLowerCase(),
    transactionHash: log.transactionHash.toLowerCase(),
    logIndex: logIndex.toString(),
    consumedKey: consumedKey(chainId, permit, launcher, nonce.toString()),
  };
}

/// Highest block whose events may be treated as consumed, given the
/// chain head and confirmation depth N. Returns null when the chain
/// is shorter than N (nothing is finalized yet).
export function finalizedThrough(headBlock, confirmations) {
  const head = toBigInt(headBlock, 'headBlock');
  if (!Number.isSafeInteger(confirmations) || confirmations < 0) {
    fail('invalid_params', 'confirmations must be a non-negative integer');
  }
  const depth = BigInt(confirmations);
  return head >= depth ? head - depth : null;
}

/// Next bounded eth_getLogs range after `checkpointBlock` (the last
/// block already scanned and durably recorded; null before the first
/// scan, when `startBlock` — recorded at deploy time — is required).
/// Returns { fromBlock, toBlock } as BigInts, or null when already
/// scanned through the finalized head. Refuses to guess a start
/// block: scanning from genesis wastes provider quota, scanning from
/// head would silently miss history and suppress the alarm.
export function nextScanRange(options) {
  const { checkpointBlock, startBlock, finalizedHead, maxRange = 2000 } = options ?? {};
  if (!Number.isSafeInteger(maxRange) || maxRange <= 0) {
    fail('invalid_params', 'maxRange must be a positive integer');
  }
  if (finalizedHead === null || finalizedHead === undefined) return null;
  const head = toBigInt(finalizedHead, 'finalizedHead');
  let from;
  if (checkpointBlock === null || checkpointBlock === undefined) {
    if (startBlock === null || startBlock === undefined) {
      fail('invalid_params', 'startBlock is required before the first scan');
    }
    from = toBigInt(startBlock, 'startBlock');
  } else {
    from = toBigInt(checkpointBlock, 'checkpointBlock') + 1n;
  }
  if (from > head) return null;
  const to = from + BigInt(maxRange) - 1n;
  return { fromBlock: from, toBlock: to > head ? head : to };
}

/// Verify the issuance-log hash chain, optionally trusting a
/// prefix the caller already verified in an earlier call
/// (pass 30): `verifiedLogPrefix = { length, tip }` means the
/// first `length` entries were verified then and chained to
/// `tip`; only the appended segment is re-hashed here. Full
/// verification is O(log size) keccak work — at 20k entries the
/// daemon paid ~10 s per reconcile per poll. The prefix claim is
/// checked against the entries actually passed (length bounds +
/// tip at that position); a caller that never verified the prefix
/// is lying to itself, the same trust as permit_api's
/// logVerifiedAtOpen (pass 26).
function verifyLogWithPrefix(logEntries, verifiedLogPrefix) {
  if (verifiedLogPrefix === null || verifiedLogPrefix === undefined) {
    const check = verifyIssuanceLog(logEntries);
    if (!check.ok) {
      fail('invalid_log', `issuance log failed verification at seq ${check.badSeq}`);
    }
    return;
  }
  const { length, tip } = verifiedLogPrefix;
  if (
    !Number.isSafeInteger(length) || length < 0 || length > logEntries.length ||
    (length === 0
      ? tip !== null && tip !== undefined
      : typeof tip !== 'string' || !/^0x[0-9a-f]{64}$/.test(tip) ||
        logEntries[length - 1]?.entryHash !== tip)
  ) {
    fail('invalid_log', 'verified log prefix does not match the log entries');
  }
  const check = length === 0
    ? verifyIssuanceLog(logEntries)
    : verifyIssuanceLog(logEntries.slice(length), {
        startSeq: length + 1,
        startPrevHash: tip,
      });
  if (!check.ok) {
    fail('invalid_log', `issuance log failed verification at seq ${check.badSeq}`);
  }
}

/// Reconcile decoded finalized events against issuance-log entries.
/// The log's hash chain is verified first; a broken chain throws
/// ('invalid_log') because no reconciliation result against a
/// tampered log can be trusted. Returns:
///   consumed — Set of consumedKey(...) for signer policy (every
///              finalized event counts as consumed, matched or not:
///              on chain the nonce is burned either way);
///   alerts   — unmatched / mismatched / duplicate events, each with
///              the identifiers an operator needs to act;
///   matched  — count of events exactly matching a log entry.
/// Expired-but-unconsumed log entries are normal and produce nothing.
export function reconcileConsumedEvents(events, logEntries, options = {}) {
  const { verifiedLogPrefix = null } = options ?? {};
  if (!Array.isArray(events) || !Array.isArray(logEntries)) {
    fail('invalid_params', 'events and logEntries must be arrays');
  }
  verifyLogWithPrefix(logEntries, verifiedLogPrefix);
  const byKey = new Map();
  for (const e of logEntries) {
    const key = consumedKey(e.chainId, e.permitAddress, e.launcher, e.nonce);
    // Pass 36: duplicate (namespace, launcher, nonce) entries were
    // last-wins in this map, so an event matching the later entry
    // reconciled as matched and the double issuance — impossible
    // for an honest signer, whose nonce is max+1 — never alarmed.
    // A chain-valid log can still be semantically impossible.
    if (byKey.has(key)) {
      fail('invalid_log', `issuance log has duplicate entries for consumed key ${key}`);
    }
    byKey.set(key, e);
  }
  const consumed = new Set();
  const alerts = [];
  let matched = 0;
  for (const event of events) {
    if (event === null || typeof event !== 'object') {
      fail('decode_error', 'event must be an object');
    }
    // Never trust a supplied consumedKey: recomputing from the
    // event fields is what makes duplicate detection (and the
    // served consumed set) mean anything. A key that disagrees
    // with its own fields is decoder/state corruption.
    if (!Number.isSafeInteger(event.chainId) || event.chainId <= 0) {
      fail('decode_error', 'event.chainId must be a positive integer');
    }
    const permitAddress = normalizeAddress(event.permitAddress, 'event.permitAddress');
    const launcher = normalizeAddress(event.launcher, 'event.launcher');
    // Field-width caps matching the reader state loader (pass 23):
    // nonce/expiry are uint256 (<= 78 digits). The loader enforced
    // this for persisted state, but reconcile itself accepted
    // unbounded digit strings (and a non-string expiry) into the
    // served consumed set and alert payloads.
    // Value cap as well as width (pass 28): 78 digits can exceed
    // uint256, a value no on-chain word can carry.
    if (typeof event.nonce !== 'string' || event.nonce.length > 78 ||
        !/^(0|[1-9][0-9]*)$/.test(event.nonce) || BigInt(event.nonce) > UINT256_MAX) {
      fail('decode_error', 'event.nonce must be a decimal string');
    }
    if (typeof event.expiry !== 'string' || event.expiry.length > 78 ||
        !/^(0|[1-9][0-9]*)$/.test(event.expiry) || BigInt(event.expiry) > UINT256_MAX) {
      fail('decode_error', 'event.expiry must be a decimal string');
    }
    if (typeof event.launchParamsHash !== 'string' || !HEX32.test(event.launchParamsHash)) {
      fail('decode_error', 'event.launchParamsHash must be a 32-byte hex word');
    }
    const key = consumedKey(event.chainId, permitAddress, launcher, String(event.nonce));
    if (event.consumedKey !== undefined && event.consumedKey !== key) {
      fail('decode_error', 'event.consumedKey does not match its fields');
    }
    // Pass 36: alerts were { type, ...event }, so an event carrying
    // its own `type` overwrote the alarm classification (a
    // compromise alarm could read as anything), and unknown fields
    // of any size rode into the alert handler / logs. Alerts now
    // carry only the known event fields, normalized, with the type
    // set by this function; optional placement identifiers are
    // included only when well-formed.
    const alertBase = {
      chainId: event.chainId,
      permitAddress,
      launcher,
      launchParamsHash: event.launchParamsHash.toLowerCase(),
      nonce: event.nonce,
      expiry: event.expiry,
      consumedKey: key,
    };
    if (typeof event.blockNumber === 'string' && event.blockNumber.length <= 20 &&
        /^(0|[1-9][0-9]*)$/.test(event.blockNumber)) {
      alertBase.blockNumber = event.blockNumber;
    }
    if (typeof event.logIndex === 'string' && event.logIndex.length <= 20 &&
        /^(0|[1-9][0-9]*)$/.test(event.logIndex)) {
      alertBase.logIndex = event.logIndex;
    }
    if (typeof event.blockHash === 'string' && HEX32.test(event.blockHash)) {
      alertBase.blockHash = event.blockHash.toLowerCase();
    }
    if (typeof event.transactionHash === 'string' && HEX32.test(event.transactionHash)) {
      alertBase.transactionHash = event.transactionHash.toLowerCase();
    }
    if (consumed.has(key)) {
      // NonceAlreadyUsed makes a second consumption impossible on
      // chain; this is endpoint/decoder corruption, not compromise.
      alerts.push({ ...alertBase, type: 'duplicate_consumption' });
      continue;
    }
    consumed.add(key);
    const entry = byKey.get(key);
    if (!entry) {
      alerts.push({ ...alertBase, type: 'unmatched_consumption' });
    } else if (
      entry.launchParamsHash.toLowerCase() !== String(event.launchParamsHash).toLowerCase() ||
      String(entry.expiry) !== String(event.expiry)
    ) {
      alerts.push({
        ...alertBase,
        type: 'mismatched_consumption',
        loggedLaunchParamsHash: entry.launchParamsHash,
        loggedExpiry: String(entry.expiry),
      });
    } else {
      matched += 1;
    }
  }
  return { consumed, alerts, matched };
}

/// Fail-closed freshness gate the signer checks before every issuance.
/// `providerFinalizedHeads` is the list of finalized head hashes seen
/// from independent providers (one entry for a single-provider
/// deployment, which must be recorded as a trust assumption in the
/// ops notes). Returns { ok, reasons } — issuance proceeds only on ok.
///
/// Both clocks must be fresh (pass 20): the last scan must be recent
/// AND the finalized block it scanned must be recent. Scan age alone
/// is not enough — providers stuck serving an old head (or a halted
/// chain) answer every poll successfully, so each poll refreshed the
/// scan timestamp and issuance stayed open indefinitely against
/// consumed/name state frozen at the stuck head, exactly what
/// docs/CONSUMED_NONCE_READER.md's "newest scanned finalized block
/// older than the bound" rule exists to prevent. The bound must
/// therefore exceed the confirmation lag (confirmations × block
/// time) plus poll interval, or the gate never opens.
export function evaluateFreshness(options) {
  const {
    nowMs,
    lastFinalizedScannedAtMs,
    finalizedBlockTimestampMs,
    stalenessBoundMs,
    providerFinalizedHeads,
    futureSkewBoundMs = 60_000,
  } = options ?? {};
  const reasons = [];
  if (
    !Number.isFinite(nowMs) ||
    !Number.isFinite(stalenessBoundMs) ||
    stalenessBoundMs <= 0 ||
    !Number.isFinite(futureSkewBoundMs) ||
    futureSkewBoundMs < 0
  ) {
    fail('invalid_params', 'nowMs and a positive stalenessBoundMs are required');
  }
  if (!Number.isFinite(lastFinalizedScannedAtMs)) {
    reasons.push('reader has never completed a finalized scan');
  } else if (lastFinalizedScannedAtMs > nowMs) {
    // Clock moved backwards after the scan: age would read
    // negative and the gate would stay open past the bound.
    reasons.push('finalized scan timestamp is in the future (clock moved backwards)');
  } else if (nowMs - lastFinalizedScannedAtMs > stalenessBoundMs) {
    reasons.push(
      `finalized scan is ${nowMs - lastFinalizedScannedAtMs}ms old, bound is ${stalenessBoundMs}ms`,
    );
  }
  if (!Number.isFinite(finalizedBlockTimestampMs)) {
    reasons.push('no finalized block timestamp available');
  } else if (finalizedBlockTimestampMs > nowMs + futureSkewBoundMs) {
    // A finalized block dated far in the future means the local
    // clock is behind or a provider is inventing timestamps; either
    // way its age cannot be trusted, so fail closed. A small skew
    // allowance covers ordinary clock drift / validator timestamp
    // tolerance.
    reasons.push(
      `finalized block timestamp is ${finalizedBlockTimestampMs - nowMs}ms in the future, skew bound is ${futureSkewBoundMs}ms`,
    );
  } else if (nowMs - finalizedBlockTimestampMs > stalenessBoundMs) {
    reasons.push(
      `finalized block is ${nowMs - finalizedBlockTimestampMs}ms old, bound is ${stalenessBoundMs}ms (chain halted or providers stuck on an old head)`,
    );
  }
  if (!Array.isArray(providerFinalizedHeads) || providerFinalizedHeads.length === 0) {
    reasons.push('no provider finalized head available');
  } else {
    // Index loop, not .map/.some (pass 36): a sparse heads array
    // ([ , ]) skipped every check and the gate read ok with no
    // provider head at all — fail-open in the freshness gate.
    const heads = [];
    for (let i = 0; i < providerFinalizedHeads.length; i++) {
      const h = providerFinalizedHeads[i];
      heads.push(typeof h === 'string' ? h.toLowerCase() : h);
    }
    if (heads.some((h) => typeof h !== 'string' || !HEX32.test(h))) {
      reasons.push('provider returned a malformed finalized head hash');
    } else if (new Set(heads).size > 1) {
      reasons.push('providers disagree on the finalized head hash');
    }
  }
  return { ok: reasons.length === 0, reasons };
}
