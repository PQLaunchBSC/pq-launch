// Launched-token index reader core (item 2): decode + metadata + index.
//
// Pure functions only — no network, no filesystem, no key material.
// The polling daemon (RPC eth_getLogs / eth_call, checkpoint
// persistence) lives in reader_daemon.mjs; this module is the part
// that must be right regardless, mirroring consumed_nonce_reader.mjs:
//
//  1. The duplicate (name, symbol) screen is only as good as this
//     index. An incomplete index must never be served as complete:
//     a launched token whose name/symbol could not be read aborts
//     the build (fail closed -> API 503 upstream_unavailable), it is
//     not silently dropped, because a dropped entry is exactly the
//     copycat the screen exists to catch.
//  2. Neither Launchpad.Launched nor TokenFactory.TokenCreated
//     carries name/symbol, so metadata comes from eth_call
//     name()/symbol() on the token. The daemon fetches; this module
//     provides the call selectors and strictly decodes the ABI
//     string returns (RPC output is untrusted input).
//  3. On chain, a params hash launches at most once
//     (AlreadyLaunched) and a token is claimed at most once
//     (isLaunchedToken). Seeing either twice in decoded events
//     means endpoint/decoder corruption, not a second launch:
//     the build aborts rather than guessing which entry is real.
//  4. Reconciliation against the issuance log is a second alarm
//     next to PermitConsumed: a finalized launch with no matching
//     log entry (same namespace, launcher = creator, nonce, params
//     hash) means a permit was consumed that the signer never
//     logged. It still belongs in the index — the token exists and
//     its name must be screened against — so it is an alert, not
//     an exclusion.

import { keccak256, bytesToHex } from './keccak.mjs';
import { verifyIssuanceLog } from './permit_signer.mjs';

const utf8 = (s) => new TextEncoder().encode(s);

export const LAUNCHED_SIGNATURE = 'Launched(address,address,bytes32,uint256)';

// Computed from the canonical signature, never hard-coded, so a
// signature change cannot silently desync the eth_getLogs filter.
export const LAUNCHED_TOPIC0 = bytesToHex(keccak256(utf8(LAUNCHED_SIGNATURE)));

// eth_call selectors for token metadata (first 4 bytes of keccak).
export const NAME_SELECTOR = bytesToHex(keccak256(utf8('name()'))).slice(0, 10);
export const SYMBOL_SELECTOR = bytesToHex(keccak256(utf8('symbol()'))).slice(0, 10);

export class LaunchedIndexError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'LaunchedIndexError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new LaunchedIndexError(code, message);
}

const HEX_ADDR = /^0x[0-9a-fA-F]{40}$/;
const HEX32 = /^0x[0-9a-fA-F]{64}$/;

const ZERO_ADDR = '0x' + '00'.repeat(20);
const ZERO_HASH = '0x' + '00'.repeat(32);

function normalizeAddress(value, field) {
  // Zero is never a legitimate value for any address these cores
  // normalize (permit/launchpad/token/creator/launcher, pass 40):
  // it passed shape checks and entered the index / consumed set,
  // where GET /tokens then 503'd the page containing it (pass 34
  // zero checks) instead of the event being refused at decode.
  if (typeof value !== 'string' || !HEX_ADDR.test(value) ||
      value.toLowerCase() === ZERO_ADDR) {
    fail('decode_error', `${field} must be a non-zero 20-byte hex address`);
  }
  return value.toLowerCase();
}

/// A 32-byte hash field that can never be zero on chain (params
/// hash, transaction hash, block hash, pass 40): zero passed the
/// shape check, persisted into reader state, and served in the
/// index until the API's zero checks 503'd the listing.
function requireNonZeroHash(value, field) {
  if (typeof value !== 'string' || !HEX32.test(value) ||
      value.toLowerCase() === ZERO_HASH) {
    fail('decode_error', `${field} must be a non-zero 32-byte hex word`);
  }
  return value.toLowerCase();
}

// JSON-RPC quantities arrive as 0x-hex strings; accept BigInt / safe
// integer too so tests and in-process callers need no encoding step.
const UINT256_MAX = (1n << 256n) - 1n;
const UINT64_MAX = (1n << 64n) - 1n;

function toBigInt(value, field) {
  // Block number / log index fit uint64 (pass 28, cf.
  // consumed_nonce_reader.mjs): a larger quantity persisted into
  // reader state the loader refuses, bricking restart.
  if (typeof value === 'bigint' && value >= 0n && value <= UINT64_MAX) return value;
  if (Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  // Cap hex width before BigInt() (pass 23, cf.
  // consumed_nonce_reader.mjs): quantities here fit uint256 at
  // most; unbounded hex from a hostile endpoint is a CPU sink
  // that also persists into state the loader then refuses.
  if (typeof value === 'string' && value.length <= 66 &&
      /^0x[0-9a-fA-F]+$/.test(value)) {
    const parsed = BigInt(value);
    if (parsed <= UINT64_MAX) return parsed;
  }
  fail('decode_error', `${field} must be a non-negative quantity`);
}

function addressFromTopic(topic, field) {
  // Indexed address: high 12 bytes must be zero padding. Non-zero
  // padding means this is not a well-formed ABI encoding of an
  // address, whatever the low 20 bytes claim.
  if (!topic.startsWith('0x' + '00'.repeat(12))) {
    fail('decode_error', `${field} topic has non-zero address padding`);
  }
  const address = '0x' + topic.slice(26);
  if (address === ZERO_ADDR) {
    fail('decode_error', `${field} topic is the zero address`);
  }
  return address;
}

/// Decode one raw eth_getLogs entry for a watched Launchpad.
/// `log` is the JSON-RPC shape: { address, topics, data, blockNumber,
/// blockHash, transactionHash, logIndex, removed }.
/// Returns a normalized event; throws LaunchedIndexError with code
/// 'decode_error' on anything malformed or not from this deployment.
/// Removed (reorged-out) logs are rejected the same way: callers must
/// handle reorgs via checkpoint walk-back, not feed orphaned events
/// into the index (a reorged-out launch never happened, and screening
/// against it would block a legitimate name forever).
export function decodeLaunchedLog(log, options) {
  const { chainId, launchpadAddress } = options ?? {};
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    fail('invalid_params', 'chainId must be a positive integer');
  }
  const launchpad = normalizeAddress(launchpadAddress, 'launchpadAddress');
  if (log === null || typeof log !== 'object') {
    fail('decode_error', 'log must be an object');
  }
  // Pass 36 (cf. consumed reader): removed: 1 / "true" was
  // accepted as a live launch; the JSON-RPC field is boolean.
  if (log.removed !== undefined && typeof log.removed !== 'boolean') {
    fail('decode_error', 'log.removed must be a boolean');
  }
  if (log.removed === true) {
    fail('decode_error', 'removed (reorged-out) log must not enter the index');
  }
  if (normalizeAddress(log.address, 'log.address') !== launchpad) {
    fail('decode_error', 'log address does not match watched launchpad');
  }
  if (!Array.isArray(log.topics) || log.topics.length !== 4) {
    fail('decode_error', 'Launched log must have exactly 4 topics');
  }
  // Index loop, not .map (pass 36): sparse topics skipped holes
  // and crashed with a raw TypeError instead of decode_error.
  const topics = [];
  for (let i = 0; i < log.topics.length; i++) {
    const t = log.topics[i];
    if (typeof t !== 'string' || !HEX32.test(t)) {
      fail('decode_error', `topics[${i}] must be a 32-byte hex word`);
    }
    topics.push(t.toLowerCase());
  }
  const [topic0, tokenTopic, creatorTopic, paramsHashTopic] = topics;
  if (topic0 !== LAUNCHED_TOPIC0) {
    fail('decode_error', 'topic0 is not Launched');
  }
  if (typeof log.data !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(log.data)) {
    fail('decode_error', 'data must be exactly one 32-byte word (nonce)');
  }
  const blockNumber = toBigInt(log.blockNumber, 'log.blockNumber');
  const logIndex = toBigInt(log.logIndex, 'log.logIndex');
  requireNonZeroHash(paramsHashTopic, 'launchParamsHash topic');
  requireNonZeroHash(log.transactionHash, 'transactionHash');
  requireNonZeroHash(log.blockHash, 'blockHash');
  return {
    chainId,
    launchpadAddress: launchpad,
    token: addressFromTopic(tokenTopic, 'token'),
    creator: addressFromTopic(creatorTopic, 'creator'),
    launchParamsHash: paramsHashTopic,
    nonce: BigInt(log.data).toString(),
    blockNumber: blockNumber.toString(),
    blockHash: log.blockHash.toLowerCase(),
    transactionHash: log.transactionHash.toLowerCase(),
    logIndex: logIndex.toString(),
  };
}

/// Strictly decode an ABI-encoded string return (eth_call name() /
/// symbol()): offset word must be 0x20, then length, then exactly
/// ceil(len/32) words of UTF-8 with zero padding. Anything else —
/// including the legacy bytes32 symbol some old tokens return — is a
/// decode error; our TaxToken returns real strings, so a non-string
/// answer means the endpoint or the token is not what we deployed.
export const MAX_METADATA_BYTES = 1024;

export function decodeAbiString(hex, field = 'string', maxBytes = MAX_METADATA_BYTES) {
  // Pass 43: a non-string field (Symbol, throwing toString) escaped
  // as a raw TypeError from the message templates below instead of
  // the coded decode_error every malformed return gets.
  if (typeof field !== 'string') field = 'string';
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    fail('decode_error', `${field} maxBytes must be a positive integer`);
  }
  // Bound the raw returndata before regex/lowercase over the whole
  // string (pass 15): the length-field cap below only ran after
  // copying however many megabytes the endpoint chose to send.
  const maxHexLength = 2 + 128 + Math.ceil(maxBytes / 32) * 64;
  if (typeof hex !== 'string' || hex.length > maxHexLength ||
      !/^0x([0-9a-fA-F]{2})*$/.test(hex)) {
    fail('decode_error', `${field} return exceeds ${maxBytes} bytes or is not even-length hex`);
  }
  const body = hex.slice(2).toLowerCase();
  if (body.length < 128) {
    fail('decode_error', `${field} return too short for offset+length`);
  }
  if (BigInt('0x' + body.slice(0, 64)) !== 32n) {
    fail('decode_error', `${field} return offset must be 0x20`);
  }
  const length = BigInt('0x' + body.slice(64, 128));
  // Bound before allocating/copying: a legit name/symbol is at most
  // 64/16 chars by issuance policy, so anything near this cap is a
  // broken or hostile endpoint trying to bloat state and the
  // public listing.
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0 || length > BigInt(maxBytes)) {
    fail('decode_error', `${field} return exceeds ${maxBytes} bytes`);
  }
  const words = (length + 31n) / 32n;
  if (BigInt(body.length) !== 128n + words * 64n) {
    fail('decode_error', `${field} return length does not match payload`);
  }
  const dataHex = body.slice(128, 128 + Number(length) * 2);
  const padding = body.slice(128 + Number(length) * 2);
  if (!/^0*$/.test(padding)) {
    fail('decode_error', `${field} return has non-zero padding`);
  }
  const bytes = new Uint8Array(Number(length));
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(dataHex.slice(i * 2, i * 2 + 2), 16);
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    fail('decode_error', `${field} return is not valid UTF-8`);
  }
}

/// Build the screening index from decoded Launched events plus token
/// metadata. `metadata` is a Map (or plain object) from token address
/// to { name, symbol } as read via name()/symbol(); keys are matched
/// case-insensitively. Returns a frozen array sorted by
/// (blockNumber, logIndex) of frozen
/// { name, symbol, token, creator, launchParamsHash, nonce,
///   blockNumber, transactionHash } — the shape permit_api injects
/// as `launched` (screening reads name/symbol; the rest is for
/// operators and the public listing).
/// Aborts (throws) on: duplicate token, duplicate params hash,
/// missing/non-string metadata. An index that might be missing an
/// entry must never reach the screen.
export function buildLaunchedIndex(events, metadata) {
  if (!Array.isArray(events)) {
    fail('invalid_params', 'events must be an array');
  }
  if (
    metadata !== null && metadata !== undefined &&
    !(metadata instanceof Map) &&
    (typeof metadata !== 'object' || Array.isArray(metadata))
  ) {
    fail('invalid_params', 'metadata must be a Map or plain object');
  }
  const meta = new Map();
  const entries =
    metadata instanceof Map ? metadata.entries() : Object.entries(metadata ?? {});
  for (const [token, value] of entries) {
    const normalized = normalizeAddress(token, 'metadata key');
    // Pass 36: case-variant duplicate keys ({0xab…: good, 0xAB…:
    // other}) silently overwrote — last wins decided which
    // name/symbol the screen checked the token against.
    if (meta.has(normalized)) {
      fail('invalid_params', `duplicate metadata for token ${normalized}`);
    }
    meta.set(normalized, value);
  }
  const seenTokens = new Set();
  const seenParams = new Set();
  const seenPositions = new Set();
  // Field-width caps matching the reader state loader (pass 23):
  // blockNumber/logIndex fit uint64 (<= 20 digits). The sort below
  // BigInt()s these, so an unbounded digit string is a CPU sink
  // the loader already rejects in persisted state but the builder
  // itself used to accept.
  // Width and value (pass 28): 20/78 digits can still exceed
  // uint64/uint256, values no on-chain quantity can carry.
  const decimalWithin = (v, maxDigits, maxValue) =>
    typeof v === 'string' && v.length <= maxDigits &&
    /^(0|[1-9][0-9]*)$/.test(v) && BigInt(v) <= maxValue;
  for (const event of events) {
    if (
      event === null ||
      typeof event !== 'object' ||
      !decimalWithin(event.blockNumber, 20, UINT64_MAX) ||
      !decimalWithin(event.logIndex, 20, UINT64_MAX)
    ) {
      fail('decode_error', 'event blockNumber/logIndex must be decimal strings');
    }
  }
  const sorted = [...events].sort((a, b) => {
    const byBlock = BigInt(a.blockNumber) - BigInt(b.blockNumber);
    if (byBlock !== 0n) return byBlock < 0n ? -1 : 1;
    const byIndex = BigInt(a.logIndex) - BigInt(b.logIndex);
    return byIndex === 0n ? 0 : byIndex < 0n ? -1 : 1;
  });
  const index = sorted.map((event) => {
    const token = normalizeAddress(event.token, 'event.token');
    const creator = normalizeAddress(event.creator, 'event.creator');
    // Nonce is uint256 (<= 78 digits, pass 23); blockNumber and
    // logIndex were width-checked before the sort.
    if (!decimalWithin(event.nonce, 78, UINT256_MAX)) {
      fail('decode_error', 'event.nonce must be a decimal string');
    }
    requireNonZeroHash(event.transactionHash, 'event.transactionHash');
    requireNonZeroHash(event.launchParamsHash, 'event.launchParamsHash');
    const paramsHash = event.launchParamsHash.toLowerCase();
    if (seenTokens.has(token)) {
      fail('duplicate_launch', `token ${token} launched twice; decoder/endpoint corruption`);
    }
    if (seenParams.has(paramsHash)) {
      fail('duplicate_launch', `params hash ${paramsHash} launched twice; decoder/endpoint corruption`);
    }
    seenTokens.add(token);
    seenParams.add(paramsHash);
    // Pass 36: one (blockNumber, logIndex) is one log on chain;
    // two launches claiming the same position (different token /
    // params, so the checks above pass) is decoder corruption
    // and both entered the index.
    const position = `${event.blockNumber}:${event.logIndex}`;
    if (seenPositions.has(position)) {
      fail('duplicate_launch', `two launches at block ${event.blockNumber} logIndex ${event.logIndex}; decoder/endpoint corruption`);
    }
    seenPositions.add(position);
    const found = meta.get(token);
    if (
      !found ||
      typeof found.name !== 'string' ||
      typeof found.symbol !== 'string' ||
      found.name === '' ||
      found.symbol === '' ||
      // UTF-16 length first (pass 28): spreading a megabyte name
      // to count code points allocates before the cap rejects.
      found.name.length > 512 || [...found.name].length > 256 ||
      found.symbol.length > 128 || [...found.symbol].length > 64
    ) {
      fail(
        'missing_metadata',
        `no name/symbol for launched token ${token}; refusing to serve an incomplete index`,
      );
    }
    return Object.freeze({
      name: found.name,
      symbol: found.symbol,
      token,
      creator,
      launchParamsHash: paramsHash,
      nonce: String(event.nonce),
      blockNumber: String(event.blockNumber),
      transactionHash: event.transactionHash.toLowerCase(),
    });
  });
  return Object.freeze(index);
}

/// Verify the issuance-log hash chain, optionally trusting a
/// prefix the caller already verified in an earlier call
/// (pass 30, mirroring consumed_nonce_reader): only the appended
/// segment after `verifiedLogPrefix = { length, tip }` is
/// re-hashed. The prefix claim is checked against the entries
/// actually passed; see the consumed reader for the trust model.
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

/// Reconcile decoded finalized launches against issuance-log entries
/// for one deployment namespace. The log's hash chain is verified
/// first; a broken chain throws ('invalid_log'). Returns
/// { matched, alerts } — an alert per launch with no entry matching
/// (chainId, permitAddress, launcher = creator, nonce, params hash).
/// Unmatched launches stay in the index regardless (see header);
/// this is purely the operator alarm.
export function reconcileLaunchedEvents(events, logEntries, options) {
  const { chainId, permitAddress, verifiedLogPrefix = null } = options ?? {};
  if (!Array.isArray(events) || !Array.isArray(logEntries)) {
    fail('invalid_params', 'events and logEntries must be arrays');
  }
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    fail('invalid_params', 'chainId must be a positive integer');
  }
  const permit = normalizeAddress(permitAddress, 'permitAddress');
  verifyLogWithPrefix(logEntries, verifiedLogPrefix);
  const byKey = new Map();
  for (const e of logEntries) {
    // Pass 43: with a trusted verified prefix the entries are not
    // re-verified here, so a prefix entry mutated after
    // verification (or hand-fed) threw a raw TypeError at
    // e.permitAddress.toLowerCase() instead of invalid_log. Shape
    // is checked before the namespace filter, prefix or not.
    if (
      e === null || typeof e !== 'object' ||
      !Number.isSafeInteger(e.chainId) || e.chainId <= 0 ||
      typeof e.permitAddress !== 'string' || !HEX_ADDR.test(e.permitAddress) ||
      e.permitAddress.toLowerCase() === ZERO_ADDR ||
      typeof e.launcher !== 'string' || !HEX_ADDR.test(e.launcher) ||
      e.launcher.toLowerCase() === ZERO_ADDR ||
      typeof e.nonce !== 'string' || e.nonce.length > 78 ||
      !/^(0|[1-9][0-9]*)$/.test(e.nonce) || BigInt(e.nonce) > UINT256_MAX ||
      typeof e.launchParamsHash !== 'string' || !HEX32.test(e.launchParamsHash) ||
      e.launchParamsHash.toLowerCase() === ZERO_HASH
    ) {
      fail('invalid_log', 'issuance log entry is malformed');
    }
    if (e.chainId !== chainId || e.permitAddress.toLowerCase() !== permit) continue;
    const key = `${e.launcher.toLowerCase()}:${e.nonce}`;
    // Pass 36 (cf. consumed reader): duplicate (launcher, nonce)
    // entries were last-wins, hiding a double issuance behind a
    // match against the later entry.
    if (byKey.has(key)) {
      fail('invalid_log', `issuance log has duplicate entries for launcher/nonce ${key}`);
    }
    byKey.set(key, e);
  }
  const alerts = [];
  let matched = 0;
  const seenLaunches = new Set();
  const seenTokens = new Set();
  const seenParams = new Set();
  for (const event of events) {
    if (event === null || typeof event !== 'object') {
      fail('decode_error', 'event must be an object');
    }
    const creator = normalizeAddress(event.creator, 'event.creator');
    const token = event.token === undefined
      ? undefined
      : normalizeAddress(event.token, 'event.token');
    if (typeof event.nonce !== 'string' || event.nonce.length > 78 ||
        !/^(0|[1-9][0-9]*)$/.test(event.nonce) || BigInt(event.nonce) > UINT256_MAX) {
      fail('decode_error', 'event.nonce must be a decimal string');
    }
    // Pass 43: zero params hash is a decode error in
    // decodeLaunchedLog (pass 40) but reconcile accepted it.
    requireNonZeroHash(event.launchParamsHash, 'event.launchParamsHash');
    // Pass 36 (cf. consumed reader): alerts were { type, ...event },
    // so an event's own `type` overwrote the alarm classification
    // and unknown fields of any size rode along. Known fields
    // only, normalized, type set here; optional placement
    // identifiers only when well-formed.
    const alertBase = {
      creator,
      nonce: event.nonce,
      launchParamsHash: event.launchParamsHash.toLowerCase(),
    };
    if (token !== undefined) alertBase.token = token;
    // Pass 43 (cf. consumed reader): optional placement
    // identifiers were width-checked only — above-uint64
    // blockNumber/logIndex and zero hashes rode into the alert.
    if (typeof event.blockNumber === 'string' && event.blockNumber.length <= 20 &&
        /^(0|[1-9][0-9]*)$/.test(event.blockNumber) &&
        BigInt(event.blockNumber) <= UINT64_MAX) {
      alertBase.blockNumber = event.blockNumber;
    }
    if (typeof event.logIndex === 'string' && event.logIndex.length <= 20 &&
        /^(0|[1-9][0-9]*)$/.test(event.logIndex) &&
        BigInt(event.logIndex) <= UINT64_MAX) {
      alertBase.logIndex = event.logIndex;
    }
    if (typeof event.blockHash === 'string' && HEX32.test(event.blockHash) &&
        event.blockHash.toLowerCase() !== ZERO_HASH) {
      alertBase.blockHash = event.blockHash.toLowerCase();
    }
    if (typeof event.transactionHash === 'string' && HEX32.test(event.transactionHash) &&
        event.transactionHash.toLowerCase() !== ZERO_HASH) {
      alertBase.transactionHash = event.transactionHash.toLowerCase();
    }
    // One permit nonce launches at most once on chain; a second
    // Launched for the same (creator, nonce) — even with a
    // different token/params — is endpoint/decoder corruption and
    // must alarm, not match the same log entry twice. Pass 36:
    // the same holds for the token and the params hash across
    // different (creator, nonce) pairs (AlreadyLaunched /
    // isLaunchedToken on chain); reconcile previously matched
    // both against their log entries with no alarm, leaving the
    // duplicate check to buildLaunchedIndex alone.
    const launchKey = `${creator}:${String(event.nonce)}`;
    const paramsHash = event.launchParamsHash.toLowerCase();
    if (
      seenLaunches.has(launchKey) ||
      (token !== undefined && seenTokens.has(token)) ||
      seenParams.has(paramsHash)
    ) {
      alerts.push({ ...alertBase, type: 'duplicate_launch' });
      continue;
    }
    seenLaunches.add(launchKey);
    if (token !== undefined) seenTokens.add(token);
    seenParams.add(paramsHash);
    // Pass 43: an event stamped with a foreign chainId could match
    // this deployment's log entry (same creator/nonce/params) and
    // suppress the unmatched alarm for a launch that never
    // happened here. Foreign-stamped events never match.
    const entry =
      event.chainId === undefined || event.chainId === chainId
        ? byKey.get(launchKey)
        : undefined;
    if (!entry) {
      alerts.push({ ...alertBase, type: 'unmatched_launch' });
    } else if (entry.launchParamsHash.toLowerCase() !== paramsHash) {
      alerts.push({ ...alertBase, type: 'launch_params_mismatch', loggedParamsHash: entry.launchParamsHash });
    } else {
      matched += 1;
    }
  }
  return { matched, alerts };
}
