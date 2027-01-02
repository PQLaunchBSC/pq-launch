// Permit signer core (item 2): validate -> recompute digest -> sign -> log.
//
// Security invariants this module exists to enforce:
//  1. The signer NEVER signs a caller-supplied digest. The digest is
//     recomputed here from validated launch params plus deployment
//     binding (chainId + LaunchPermit address), exactly mirroring
//     LaunchPermit.hashLaunchParams / permitDigest. A request carrying
//     its own digest/signature fields is rejected outright, so a buggy
//     or malicious API layer cannot turn the signer into a signing
//     oracle for arbitrary messages.
//  2. Every issued permit is appended to a hash-chained public issuance
//     log BEFORE the signature is returned. If the authority key is
//     ever compromised, a forged-permit launch shows up as a launch
//     with no matching log entry; tampering with past entries breaks
//     the chain (see verifyIssuanceLog). The log records the digest,
//     never the signature.
//  3. No key material lives here. Signing is an injected function
//     (digestBytes -> signatureHex); production wiring supplies the
//     ML-DSA-65 signer under whatever custody CC picks, tests supply a
//     fake. This file must stay importable without any secret present.
//
// History for the rate-limit checks is derived from the log itself
// (plus a caller-supplied set of consumed keys read from on-chain
// PermitConsumed events; see consumedKey), so a stale external history
// cannot be used to slip a second live permit past the policy.
//
//  4. Log entries are namespaced by (chainId, permitAddress). Authority
//     rotation redeploys the whole stack (docs/ROTATION_RUNBOOK.md), so
//     nonces restart at 1 on the new LaunchPermit contract: without the
//     namespace, an old-stack entry would block the new stack's live
//     slot, inflate its next nonce, and a consumed (launcher, nonce) on
//     one stack would free a live permit on the other. The namespace is
//     inside the entry hash, so it cannot be rewritten after the fact.
//     The daily issuance cap deliberately still counts across
//     namespaces — rotation must not reset the anti-spam budget.

import { keccak256, bytesToHex, hexToBytes } from './keccak.mjs';
import {
  POLICY,
  PermitRequestError,
  validateLaunchParams,
  checkIssuanceAllowed,
  hasValidAddressChecksum,
  validatePolicy,
} from './permit_request.mjs';
import { skeleton, screenTokenName } from './name_screening.mjs';
import { hasDuplicateObjectKeys } from './json_strict.mjs';

const utf8 = (s) => new TextEncoder().encode(s);
const concat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));
const MAX_UINT256 = 2n ** 256n - 1n;
// Pass 27: wordUint silently produced a >32-byte word for values
// above uint256 and threw raw TypeError/SyntaxError for junk, so the
// exported digest helpers could return a digest that mirrors no
// abi.encode the contract computes. Refuse anything unencodable.
const wordUint = (n) => {
  let v;
  try {
    v = BigInt(n);
  } catch {
    fail('invalid_params', 'uint256 word value is malformed');
  }
  if (typeof n === 'number' && !Number.isSafeInteger(n)) {
    fail('invalid_params', 'uint256 word value is malformed');
  }
  if (v < 0n || v > MAX_UINT256) fail('invalid_params', 'uint256 word value out of range');
  return hexToBytes('0x' + v.toString(16).padStart(64, '0'));
};
const wordAddr = (a) => {
  if (typeof a !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(a)) {
    fail('invalid_params', 'address word value is malformed');
  }
  return wordUint(BigInt(a));
};

export const DOMAIN = 'PQ-BSC LaunchPermit v1';
export const DOMAIN_HASH = bytesToHex(keccak256(utf8(DOMAIN)));

function fail(code, message) {
  throw new PermitRequestError(code, message);
}

/// Mirror of LaunchPermit.hashLaunchParams: string fields hashed first,
/// then abi.encode(keccak(name), keccak(symbol), totalSupply, creator,
/// metadataHash) — five 32-byte words, metadataHash as the raw word.
export function launchParamsHash(params, policy = POLICY) {
  // Pass 42: policy was not threaded through, so issuePermit under
  // a loosened operator policy (e.g. maxNameLength 100) validated
  // the request, then re-validated it here against the defaults
  // and refused a launchable 80-char name the policy allowed.
  const p = validateLaunchParams(params, policy);
  return bytesToHex(
    keccak256(
      concat(
        keccak256(utf8(p.name)),
        keccak256(utf8(p.symbol)),
        wordUint(p.totalSupply),
        wordAddr(p.creator),
        hexToBytes(p.metadataHash),
      ),
    ),
  );
}

/// Mirror of LaunchPermit.permitDigest: abi.encode(DOMAIN, chainId,
/// permitContract, launcher, launchParamsHash, nonce, expiry).
export function permitDigest(args) {
  const { chainId, permitAddress, launcher, paramsHash, nonce, expiry } = args ?? {};
  // Pass 27: a short paramsHash (0x11) was concatenated as a 1-byte
  // word, yielding a digest for no real permit; validate every field
  // to the shape abi.encode would carry before hashing.
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    fail('invalid_params', 'chainId must be a positive integer');
  }
  if (typeof paramsHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(paramsHash)) {
    fail('invalid_params', 'paramsHash must be a 32-byte hex hash');
  }
  if (
    !(typeof nonce === 'bigint' || Number.isSafeInteger(nonce)) ||
    BigInt(nonce) < 1n || BigInt(nonce) > MAX_UINT256
  ) {
    fail('invalid_params', 'nonce must be a uint256 >= 1');
  }
  if (!Number.isSafeInteger(expiry) || expiry <= 0) {
    fail('invalid_params', 'expiry must be a positive integer (unix seconds)');
  }
  return bytesToHex(
    keccak256(
      concat(
        hexToBytes(DOMAIN_HASH),
        wordUint(chainId),
        wordAddr(permitAddress),
        wordAddr(launcher),
        hexToBytes(paramsHash),
        wordUint(nonce),
        wordUint(expiry),
      ),
    ),
  );
}

/// Hash of the screened (name, symbol) skeleton pair, recorded in
/// every log entry as the pending-permit name reservation (invariant
/// 5). Skeletons contain only letters/numbers, so the '|' separators
/// cannot be smuggled across the name/symbol boundary. This is a
/// reservation key, not a secrecy mechanism: a guessable name pair
/// can be dictionary-checked against it, exactly as launchParamsHash
/// already allows for the full params.
export function namePairHash(name, symbol) {
  // Pass 33: non-strings skeletoned to '' (every garbage pair
  // collided on one reservation hash) and unbounded strings paid
  // full NFKD skeletoning — the API calls this on the raw request
  // name/symbol. Caps are the policy ceilings (256/64 code points,
  // so 512/128 UTF-16 units) validatePolicy allows.
  if (
    typeof name !== 'string' || name.length > 512 ||
    typeof symbol !== 'string' || symbol.length > 128
  ) {
    fail('invalid_params', 'name/symbol must be bounded strings');
  }
  return bytesToHex(
    keccak256(utf8(`pqlaunch-name-pair-v1|${skeleton(name)}|${skeleton(symbol)}`)),
  );
}

const GENESIS_HASH = '0x' + '00'.repeat(32);

function entryHash(entry) {
  // Canonical field order; any edit to a logged field changes the hash
  // and breaks every later link in the chain.
  return bytesToHex(
    keccak256(
      utf8(
        [
          entry.seq,
          entry.chainId,
          entry.permitAddress,
          entry.issuedAt,
          entry.launcher,
          entry.nonce,
          entry.expiry,
          entry.launchParamsHash,
          entry.namePairHash,
          entry.digest,
          entry.prevHash,
        ].join('|'),
      ),
    ),
  );
}

/// Key for the caller-supplied consumed set: one PermitConsumed event
/// on one deployment. Namespaced exactly like log entries, so the
/// consumed-nonce reader can merge events from the old and new stacks
/// (rotation monitoring) without collisions.
export function consumedKey(chainId, permitAddress, launcher, nonce) {
  // Pass 33: fields were String()-coerced unchecked, so a garbage
  // key (object toString, megabyte nonce) could be minted here and
  // then never match the reader's canonical keys — silently
  // freeing a live slot, the failure the API's consumed-key regex
  // exists to catch downstream. Mint only canonical keys. Nonce 0
  // stays legal: it is real chain state (pass 23).
  const nonceStr =
    typeof nonce === 'bigint' || Number.isSafeInteger(nonce) ? String(nonce) : nonce;
  if (
    !Number.isSafeInteger(chainId) || chainId <= 0 ||
    typeof permitAddress !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(permitAddress) ||
    typeof launcher !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(launcher) ||
    typeof nonceStr !== 'string' || !/^(0|[1-9][0-9]{0,77})$/.test(nonceStr) ||
    BigInt(nonceStr) > MAX_UINT256
  ) {
    fail('invalid_params', 'consumed key fields are malformed');
  }
  return `${chainId}:${permitAddress.toLowerCase()}:${launcher.toLowerCase()}:${nonceStr}`;
}

function isNamespace(chainId, permitAddress) {
  return (
    Number.isSafeInteger(chainId) &&
    chainId > 0 &&
    typeof permitAddress === 'string' &&
    /^0x[0-9a-f]{40}$/.test(permitAddress) &&
    BigInt(permitAddress) !== 0n
  );
}

/// Append-only, hash-chained issuance log. In production this is
/// persisted (JSONL via toJSONL) and published; the persistence layer
/// must durably write the entry before the signature is released —
/// issuePermit appends before returning, but only the caller can make
/// that append durable.
export class IssuanceLog {
  #entries = [];
  // Pass 27 indexes, maintained on append and rebuilt on fromJSONL:
  // issuePermit previously copied the whole log twice per issuance
  // (history map + namespace filter, ~34 ms at 20k entries and
  // growing with every launch ever) to find one launcher's records.
  // The rate-limit / live-slot checks only ever read that launcher's
  // entries, and the nonce only its namespace maximum.
  #byLauncher = new Map();
  #maxNonce = new Map();

  #indexEntry(entry) {
    const list = this.#byLauncher.get(entry.launcher);
    if (list) list.push(entry);
    else this.#byLauncher.set(entry.launcher, [entry]);
    const key = `${entry.chainId}:${entry.permitAddress}:${entry.launcher}`;
    const nonce = BigInt(entry.nonce);
    if (nonce > (this.#maxNonce.get(key) ?? 0n)) this.#maxNonce.set(key, nonce);
  }

  /// Copies of one launcher's entries across all namespaces (the
  /// daily cap counts across rotation), oldest first.
  entriesForLauncher(launcher) {
    // Pass 33: a malformed launcher returned [] — a history that
    // looks empty, hiding any live permit from the rate-limit
    // checks built on it. Fail closed like the history validators.
    if (typeof launcher !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(launcher)) {
      fail('invalid_params', 'launcher must be a 20-byte hex address');
    }
    return (this.#byLauncher.get(launcher.toLowerCase()) ?? []).map((e) => ({ ...e }));
  }

  /// Next nonce for a launcher on one deployment (1 if none issued).
  nextNonceFor(chainId, permitAddress, launcher) {
    // Pass 33: garbage namespace/launcher coerced to a fresh key
    // and answered 1 — a nonce restart for a deployment that may
    // already have issued. Validate the namespace exactly as
    // append does, and refuse an exhausted nonce space instead of
    // returning uint256 max + 1.
    const permit = typeof permitAddress === 'string' ? permitAddress.toLowerCase() : permitAddress;
    if (
      !isNamespace(chainId, permit) ||
      typeof launcher !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(launcher)
    ) {
      fail('invalid_params', 'nextNonceFor needs a valid chainId + permitAddress + launcher');
    }
    const key = `${chainId}:${permit}:${launcher.toLowerCase()}`;
    const max = this.#maxNonce.get(key) ?? 0n;
    if (max >= MAX_UINT256) fail('invalid_params', 'nonce space exhausted for launcher');
    return max + 1n;
  }

  get entries() {
    return this.#entries.map((e) => ({ ...e }));
  }

  // Bounded accessors (pass 26): `entries` copies the whole log, so
  // callers that only need the length, the tip, or one page paid
  // O(log size) per unauthenticated request despite pagination and
  // health caching at their layer. These copy at most the slice
  // asked for; entry objects are frozen internally and still copied
  // out, so callers cannot mutate the chain.
  get length() {
    return this.#entries.length;
  }

  entryAt(index) {
    if (!Number.isSafeInteger(index) || index < 0 || index >= this.#entries.length) {
      return undefined;
    }
    return { ...this.#entries[index] };
  }

  entriesRange(start, end) {
    const from = Number.isSafeInteger(start) ? Math.max(start, 0) : 0;
    const to = Number.isSafeInteger(end) ? Math.min(end, this.#entries.length) : this.#entries.length;
    if (to <= from) return [];
    return this.#entries.slice(from, to).map((e) => ({ ...e }));
  }

  append(fields) {
    const { chainId, permitAddress, issuedAt, launcher, nonce, expiry } = fields ?? {};
    const paramsHash = fields?.launchParamsHash;
    const pairHash = fields?.namePairHash;
    const digest = fields?.digest;
    const permit = typeof permitAddress === 'string' ? permitAddress.toLowerCase() : permitAddress;
    if (!isNamespace(chainId, permit)) {
      fail('invalid_params', 'log entry must carry a valid chainId + permitAddress namespace');
    }
    // Validate every field to the same shape verifyIssuanceLog
    // demands (pass 17): append is public, and a garbage entry
    // (string issuedAt carrying the '|' separator, junk hashes)
    // previously entered the chain and made the whole log
    // unverifiable — bricking the store on next open — instead of
    // being refused here, before anything is chained onto it.
    const lowerLauncher = typeof launcher === 'string' ? launcher.toLowerCase() : '';
    const nonceStr = typeof nonce === 'bigint' || Number.isSafeInteger(nonce) ? String(nonce) : nonce;
    const lowerHash = (v) => (typeof v === 'string' ? v.toLowerCase() : '');
    if (
      !Number.isSafeInteger(issuedAt) || issuedAt <= 0 ||
      !/^0x[0-9a-f]{40}$/.test(lowerLauncher) || BigInt(lowerLauncher) === 0n ||
      // Pass 27: nonce had no width cap — a 100k-digit nonce chained
      // and verified fine, bloating the public log and every later
      // BigInt conversion. uint256 is at most 78 digits.
      typeof nonceStr !== 'string' || !/^[1-9][0-9]{0,77}$/.test(nonceStr) ||
      BigInt(nonceStr) > MAX_UINT256 ||
      // Pass 42: expiry more than the maximum policy TTL (30d,
      // validatePolicy's ceiling) past issuedAt is an entry no
      // issuance could produce; chained, it would block the
      // launcher's live slot for that whole span.
      !Number.isSafeInteger(expiry) || expiry <= issuedAt ||
      expiry - issuedAt > 30 * 24 * 60 * 60 ||
      !/^0x[0-9a-f]{64}$/.test(lowerHash(paramsHash)) ||
      !/^0x[0-9a-f]{64}$/.test(lowerHash(pairHash)) ||
      !/^0x[0-9a-f]{64}$/.test(lowerHash(digest))
    ) {
      fail('invalid_params', 'log entry fields are malformed; refusing to chain an unverifiable entry');
    }
    // Pass 42: a second entry for the same (namespace, launcher,
    // nonce) chained and verified fine, yet only one of the two
    // permits can ever launch (nonce single-use on chain) and the
    // pair reads as two live permits in history. issuePermit
    // always appends max+1; refuse duplicates at the log itself.
    const dup = (this.#byLauncher.get(lowerLauncher) ?? []).some(
      (e) => e.chainId === chainId && e.permitAddress === permit && e.nonce === nonceStr,
    );
    if (dup) {
      fail('invalid_params', 'log already holds an entry for this launcher nonce on this deployment');
    }
    const entry = {
      seq: this.#entries.length + 1,
      chainId,
      permitAddress: permit,
      issuedAt,
      launcher: lowerLauncher,
      nonce: nonceStr,
      expiry,
      launchParamsHash: lowerHash(paramsHash),
      namePairHash: lowerHash(pairHash),
      digest: lowerHash(digest),
      prevHash: this.#entries.length ? this.#entries[this.#entries.length - 1].entryHash : GENESIS_HASH,
    };
    entry.entryHash = entryHash(entry);
    this.#entries.push(Object.freeze(entry));
    this.#indexEntry(entry);
    return { ...entry };
  }

  toJSONL() {
    return this.#entries.map((e) => JSON.stringify(e)).join('\n') + (this.#entries.length ? '\n' : '');
  }

  static fromJSONL(text) {
    // Pass 33: non-string input and malformed JSON threw raw
    // TypeError/SyntaxError; a corrupt log file must surface as
    // the same invalid_log refusal as a broken hash chain, so
    // startup handling has one error shape to deal with.
    if (typeof text !== 'string') fail('invalid_log', 'issuance log text must be a string');
    const log = new IssuanceLog();
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      let entry;
      try {
        entry = JSON.parse(line);
      } catch {
        fail('invalid_log', 'issuance log line is not valid JSON');
      }
      // Duplicate keys (pass 54): JSON.parse keeps the last, so a
      // line carrying e.g. two "launcher" values verified against
      // the second while a first-wins reader (mirror, auditor)
      // saw a different history than the hash chain vouches for.
      if (hasDuplicateObjectKeys(line)) {
        fail('invalid_log', 'issuance log line has duplicate object keys');
      }
      log.#entries.push(Object.freeze(entry));
    }
    const check = verifyIssuanceLog(log.entries);
    if (!check.ok) fail('invalid_log', `issuance log failed verification at seq ${check.badSeq}`);
    for (const entry of log.#entries) log.#indexEntry(entry);
    return log;
  }
}

const ENTRY_KEYS = [
  'seq', 'chainId', 'permitAddress', 'issuedAt', 'launcher', 'nonce',
  'expiry', 'launchParamsHash', 'namePairHash', 'digest', 'prevHash',
  'entryHash',
];
const LOWER_ADDRESS_RE = /^0x[0-9a-f]{40}$/;
const LOWER_BYTES32_RE = /^0x[0-9a-f]{64}$/;

/// Strict entry shape (pass 10). The entry hash joins fields with '|',
/// so every field must be constrained to a format that cannot contain
/// the separator (or smuggle a boundary shift); extra fields are
/// rejected so a published snapshot cannot carry unauthenticated
/// metadata (e.g. a fake "signature") alongside a valid chain. Never
/// throws: snapshots come from untrusted mirrors.
function isWellFormedEntry(e) {
  if (e === null || typeof e !== 'object' || Array.isArray(e)) return false;
  const keys = Object.keys(e);
  if (keys.length !== ENTRY_KEYS.length || !ENTRY_KEYS.every((k) => k in e)) return false;
  return (
    Number.isSafeInteger(e.seq) && e.seq > 0 &&
    isNamespace(e.chainId, e.permitAddress) &&
    Number.isSafeInteger(e.issuedAt) && e.issuedAt > 0 &&
    typeof e.launcher === 'string' && LOWER_ADDRESS_RE.test(e.launcher) &&
    BigInt(e.launcher) !== 0n &&
    typeof e.nonce === 'string' && /^[1-9][0-9]{0,77}$/.test(e.nonce) &&
    BigInt(e.nonce) <= MAX_UINT256 &&
    Number.isSafeInteger(e.expiry) && e.expiry > e.issuedAt &&
    // Pass 42: same 30d TTL ceiling append enforces; a snapshot
    // entry claiming a longer-lived permit was never issued here.
    e.expiry - e.issuedAt <= 30 * 24 * 60 * 60 &&
    typeof e.launchParamsHash === 'string' && LOWER_BYTES32_RE.test(e.launchParamsHash) &&
    typeof e.namePairHash === 'string' && LOWER_BYTES32_RE.test(e.namePairHash) &&
    typeof e.digest === 'string' && LOWER_BYTES32_RE.test(e.digest) &&
    typeof e.prevHash === 'string' && LOWER_BYTES32_RE.test(e.prevHash) &&
    typeof e.entryHash === 'string' && LOWER_BYTES32_RE.test(e.entryHash)
  );
}

/// Recompute the hash chain; returns { ok } or { ok: false, badSeq }.
/// Never throws on malformed input. With { startSeq, startPrevHash }
/// the array is verified as the segment beginning at that seq chained
/// onto that hash (pass 26: incremental health verification of only
/// the entries appended since the last check, instead of re-hashing
/// the whole log after every issuance).
export function verifyIssuanceLog(entries, options = {}) {
  // Pass 33: null options destructured into a raw TypeError,
  // breaking the never-throws contract snapshots rely on.
  // Pass 42: getters/Proxies broke it again — an entry with a
  // throwing `seq` getter, options with a throwing getter, or a
  // Proxy array all threw raw instead of returning { ok: false }
  // (cf. verifyPublicSnapshot, pass 41). JSON snapshots cannot
  // carry getters, but the contract is never-throws, so enforce
  // it structurally. Also flag duplicate (namespace, launcher,
  // nonce) pairs within the verified segment: append refuses
  // them (pass 42), so a snapshot carrying one was not produced
  // by this log. (Segment verification cannot see duplicates
  // against earlier segments; the full-log verify can.)
  let badSeq = 1;
  try {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      return { ok: false, badSeq: 1 };
    }
    const { startSeq = 1, startPrevHash = GENESIS_HASH } = options;
    if (!Array.isArray(entries)) return { ok: false, badSeq: 1 };
    if (
      !Number.isSafeInteger(startSeq) || startSeq < 1 ||
      typeof startPrevHash !== 'string' || !LOWER_BYTES32_RE.test(startPrevHash)
    ) {
      return { ok: false, badSeq: 1 };
    }
    badSeq = startSeq;
    let prevHash = startPrevHash;
    const seenNonces = new Set();
    for (let i = 0; i < entries.length; i++) {
      badSeq = startSeq + i;
      const e = entries[i];
      // Entries without a valid namespace (pre-namespacing format) are
      // rejected, not silently reinterpreted: no production log exists
      // yet, and guessing a namespace for a historical entry could
      // attribute it to the wrong deployment.
      if (
        !isWellFormedEntry(e) ||
        e.seq !== startSeq + i ||
        e.prevHash !== prevHash ||
        e.entryHash !== entryHash(e)
      ) {
        return { ok: false, badSeq: Number.isSafeInteger(e?.seq) ? e.seq : startSeq + i };
      }
      const nonceKey = `${e.chainId}:${e.permitAddress}:${e.launcher}:${e.nonce}`;
      if (seenNonces.has(nonceKey)) return { ok: false, badSeq: e.seq };
      seenNonces.add(nonceKey);
      prevHash = e.entryHash;
    }
    return { ok: true };
  } catch {
    return { ok: false, badSeq };
  }
}

/// Issue one permit. `request` is the raw launch params (name, symbol,
/// totalSupply, creator, launcher, metadataHash) — nothing else is
/// accepted. `sign(digestBytes)` is the injected authority signer and
/// must return the signature as 0x-hex. `consumed` is a Set of
/// consumedKey(chainId, permitAddress, launcher, nonce) strings
/// observed consumed on chain.
///
/// Returns { permit, launchParamsHash, digest, signature, logEntry }.
/// Throws PermitRequestError on any policy violation; on throw, nothing
/// is signed and nothing is logged.
export function issuePermit(args) {
  const { request, chainId, permitAddress, nowSeconds, sign, log, consumed = new Set(), policy = POLICY } = args ?? {};
  if (request === null || typeof request !== 'object') fail('invalid_params', 'request must be an object');
  for (const forbidden of ['digest', 'signature', 'launchParamsHash', 'nonce', 'expiry']) {
    if (forbidden in request) {
      fail('invalid_params', `request must not carry its own ${forbidden}; the signer derives it`);
    }
  }
  if (!Number.isSafeInteger(chainId) || chainId <= 0) fail('invalid_params', 'chainId must be a positive integer');
  if (
    typeof permitAddress !== 'string' ||
    !/^0x[0-9a-fA-F]{40}$/.test(permitAddress) ||
    BigInt(permitAddress) === 0n ||
    !hasValidAddressChecksum(permitAddress)
  ) {
    fail('invalid_params', 'permitAddress must be a non-zero 20-byte hex address with a valid EIP-55 checksum');
  }
  if (typeof sign !== 'function') fail('invalid_params', 'sign must be a function');
  // Pass 27: a non-Set consumed (array from a wiring typo) threw
  // TypeError mid-issuance once history was non-empty; refuse upfront.
  if (!(consumed instanceof Set)) fail('invalid_params', 'consumed must be a Set of consumed keys');
  if (!(log instanceof IssuanceLog)) fail('invalid_params', 'log must be an IssuanceLog');
  validatePolicy(policy);

  const params = validateLaunchParams(request, policy);
  // Pass 52: reserved-name/brand screening in the signing core,
  // not only the API layer. The core is the last line before a
  // signature exists; a caller bypassing the API (operator tool,
  // future embedder) could previously get 'Binance'/'BNB' signed.
  // Launched-pair duplicates stay the API's job (it owns the
  // index); this is the static reserved/brand screen.
  const screening = screenTokenName(params.name, params.symbol);
  if (!screening.ok) {
    fail('name_screening_failed',
      `token name/symbol rejected by screening (${screening.reasons.join(', ')})`);
  }

  const permit = permitAddress.toLowerCase();
  const inNamespace = (e) => e.chainId === chainId && e.permitAddress === permit;
  // Live-permit slot is per deployment: an entry from another stack
  // (pre-rotation, or another chain) is marked consumed for that check
  // so it cannot block issuance here, but it stays in the history so
  // the rolling daily cap still counts it (invariant 4).
  const history = log.entriesForLauncher(params.launcher).map((e) => ({
    launcher: e.launcher,
    issuedAt: e.issuedAt,
    expiry: e.expiry,
    nonce: e.nonce,
    consumed:
      !inNamespace(e) || consumed.has(consumedKey(e.chainId, e.permitAddress, e.launcher, e.nonce)),
  }));
  const { expiry } = checkIssuanceAllowed(history, params.launcher, nowSeconds, policy);
  // Nonces are per deployment too: only this stack's entries advance
  // the sequence, so a rotated stack restarts at 1 as the contract does.
  const nonce = log.nextNonceFor(chainId, permit, params.launcher);

  const paramsHash = launchParamsHash(params, policy);
  const digest = permitDigest({
    chainId,
    permitAddress,
    launcher: params.launcher,
    paramsHash,
    nonce,
    expiry,
  });

  let signature;
  try {
    signature = sign(hexToBytes(digest));
  } catch (e) {
    // Pass 42: a throwing signer (HSM offline, custody service
    // down) propagated its raw error — internal detail an API
    // layer might echo, and a shape callers cannot switch on.
    // Surface the same signer_error as a malformed signature;
    // the original stays on `cause` for operator logs. Nothing
    // is logged, so no slot/nonce is burned.
    const err = new PermitRequestError('signer_error', 'authority signer failed');
    err.cause = e;
    throw err;
  }
  // Exact ML-DSA-65 size, checked BEFORE logging: a short/garbled
  // signature can never verify on chain, and logging it would burn
  // the launcher's live slot + daily budget on an unusable permit
  // (pass 12).
  if (typeof signature !== 'string' || !/^0x[0-9a-fA-F]{6618}$/.test(signature)) {
    fail('signer_error', 'signer did not return a 3309-byte ML-DSA-65 signature');
  }

  // Log before releasing the signature (see header invariant 2).
  const logEntry = log.append({
    chainId,
    permitAddress: permit,
    issuedAt: nowSeconds,
    launcher: params.launcher,
    nonce,
    expiry,
    launchParamsHash: paramsHash,
    namePairHash: namePairHash(params.name, params.symbol),
    digest,
  });

  return Object.freeze({
    permit: Object.freeze({
      launcher: params.launcher,
      launchParamsHash: paramsHash,
      nonce,
      expiry,
    }),
    params,
    digest,
    signature: signature.toLowerCase(),
    logEntry,
  });
}
