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
//   GET  /permits/log   public issuance log entries (no signatures)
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

import { PermitRequestError, POLICY } from './permit_request.mjs';
import { issuePermit, verifyIssuanceLog } from './permit_signer.mjs';
import { screenTokenName } from './name_screening.mjs';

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
/// nowSeconds() -> unix seconds, policy, screening {extraReserved,
/// extraBrands}. Defaults: empty consumed/launched (local dev only —
/// production must wire the real readers), wall clock, POLICY.
export function createPermitApi({
  chainId,
  permitAddress,
  sign,
  log,
  getConsumed = () => new Set(),
  getLaunched = () => [],
  persistLogEntry = null,
  nowSeconds = () => Math.floor(Date.now() / 1000),
  policy = POLICY,
  screening = {},
} = {}) {
  if (typeof sign !== 'function') throw new TypeError('sign must be a function');
  if (!log || !Array.isArray(log.entries)) throw new TypeError('log must be an IssuanceLog');
  if (persistLogEntry !== null && typeof persistLogEntry !== 'function') {
    throw new TypeError('persistLogEntry must be a function or null');
  }

  async function handlePostPermits(body) {
    if (body === null || typeof body !== 'object' || Array.isArray(body)) {
      return errorReply('invalid_params', 'body must be a JSON object');
    }
    for (const field of Object.keys(body)) {
      if (!BODY_FIELDS.has(field)) {
        return errorReply('invalid_params', `unknown field: ${field}`);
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

  async function handle({ method, path, body } = {}) {
    const route = String(path ?? '').split('?')[0];
    if (method === 'GET' && route === '/health') {
      return reply(200, {
        ok: true,
        chainId,
        permitAddress: String(permitAddress).toLowerCase(),
        logEntries: log.entries.length,
        logValid: verifyIssuanceLog(log.entries).ok,
      });
    }
    if (method === 'GET' && route === '/permits/log') {
      return reply(200, { entries: log.entries });
    }
    if (method === 'POST' && route === '/permits') {
      return handlePostPermits(body);
    }
    if (route === '/permits' || route === '/permits/log' || route === '/health') {
      return reply(405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
    }
    return reply(404, { error: { code: 'not_found', message: 'not found' } });
  }

  return Object.freeze({ handle });
}
