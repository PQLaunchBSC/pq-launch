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
  nextNonce,
  hasValidAddressChecksum,
  validatePolicy,
} from './permit_request.mjs';
import { skeleton } from './name_screening.mjs';

const utf8 = (s) => new TextEncoder().encode(s);
const concat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));
const wordUint = (n) => hexToBytes('0x' + BigInt(n).toString(16).padStart(64, '0'));
const wordAddr = (a) => wordUint(BigInt(a));

export const DOMAIN = 'PQ-BSC LaunchPermit v1';
export const DOMAIN_HASH = bytesToHex(keccak256(utf8(DOMAIN)));

function fail(code, message) {
  throw new PermitRequestError(code, message);
}

/// Mirror of LaunchPermit.hashLaunchParams: string fields hashed first,
/// then abi.encode(keccak(name), keccak(symbol), totalSupply, creator,
/// metadataHash) — five 32-byte words, metadataHash as the raw word.
export function launchParamsHash(params) {
  const p = validateLaunchParams(params);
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
export function permitDigest({ chainId, permitAddress, launcher, paramsHash, nonce, expiry }) {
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
  return `${chainId}:${String(permitAddress).toLowerCase()}:${String(launcher).toLowerCase()}:${nonce}`;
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

  get entries() {
    return this.#entries.map((e) => ({ ...e }));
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
      typeof nonceStr !== 'string' || !/^[1-9][0-9]*$/.test(nonceStr) ||
      !Number.isSafeInteger(expiry) || expiry <= issuedAt ||
      !/^0x[0-9a-f]{64}$/.test(lowerHash(paramsHash)) ||
      !/^0x[0-9a-f]{64}$/.test(lowerHash(pairHash)) ||
      !/^0x[0-9a-f]{64}$/.test(lowerHash(digest))
    ) {
      fail('invalid_params', 'log entry fields are malformed; refusing to chain an unverifiable entry');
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
    return { ...entry };
  }

  toJSONL() {
    return this.#entries.map((e) => JSON.stringify(e)).join('\n') + (this.#entries.length ? '\n' : '');
  }

  static fromJSONL(text) {
    const log = new IssuanceLog();
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      log.#entries.push(Object.freeze(JSON.parse(line)));
    }
    const check = verifyIssuanceLog(log.entries);
    if (!check.ok) fail('invalid_log', `issuance log failed verification at seq ${check.badSeq}`);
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
    typeof e.nonce === 'string' && /^[1-9][0-9]*$/.test(e.nonce) &&
    Number.isSafeInteger(e.expiry) && e.expiry > e.issuedAt &&
    typeof e.launchParamsHash === 'string' && LOWER_BYTES32_RE.test(e.launchParamsHash) &&
    typeof e.namePairHash === 'string' && LOWER_BYTES32_RE.test(e.namePairHash) &&
    typeof e.digest === 'string' && LOWER_BYTES32_RE.test(e.digest) &&
    typeof e.prevHash === 'string' && LOWER_BYTES32_RE.test(e.prevHash) &&
    typeof e.entryHash === 'string' && LOWER_BYTES32_RE.test(e.entryHash)
  );
}

/// Recompute the hash chain; returns { ok } or { ok: false, badSeq }.
/// Never throws on malformed input.
export function verifyIssuanceLog(entries) {
  if (!Array.isArray(entries)) return { ok: false, badSeq: 1 };
  let prevHash = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    // Entries without a valid namespace (pre-namespacing format) are
    // rejected, not silently reinterpreted: no production log exists
    // yet, and guessing a namespace for a historical entry could
    // attribute it to the wrong deployment.
    if (
      !isWellFormedEntry(e) ||
      e.seq !== i + 1 ||
      e.prevHash !== prevHash ||
      e.entryHash !== entryHash(e)
    ) {
      return { ok: false, badSeq: Number.isSafeInteger(e?.seq) ? e.seq : i + 1 };
    }
    prevHash = e.entryHash;
  }
  return { ok: true };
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
export function issuePermit({ request, chainId, permitAddress, nowSeconds, sign, log, consumed = new Set(), policy = POLICY }) {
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
  if (!(log instanceof IssuanceLog)) fail('invalid_params', 'log must be an IssuanceLog');
  validatePolicy(policy);

  const params = validateLaunchParams(request, policy);

  const permit = permitAddress.toLowerCase();
  const inNamespace = (e) => e.chainId === chainId && e.permitAddress === permit;
  // Live-permit slot is per deployment: an entry from another stack
  // (pre-rotation, or another chain) is marked consumed for that check
  // so it cannot block issuance here, but it stays in the history so
  // the rolling daily cap still counts it (invariant 4).
  const history = log.entries.map((e) => ({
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
  const nonce = nextNonce(
    log.entries.filter(inNamespace),
    params.launcher,
  );

  const paramsHash = launchParamsHash(params);
  const digest = permitDigest({
    chainId,
    permitAddress,
    launcher: params.launcher,
    paramsHash,
    nonce,
    expiry,
  });

  const signature = sign(hexToBytes(digest));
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
