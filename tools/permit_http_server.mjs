// Thin HTTP adapter + service wiring for permit issuance (item 2).
//
// permit_api.mjs is framework-free ({method, path, body} in, {status,
// json} out); this module is the node:http termination it always
// needed, plus the one production wiring of the pieces:
//
//   openIssuanceLog(logPath)          durable hash-chained log
//     -> createPermitApi({..., persistLogEntry: store.persist})
//     -> createPermitHttpServer(api)  JSON in/out, nothing else
//
// Fail-closed choices, deliberate:
// - createPermitService REQUIRES getConsumed and getLaunched. The API
//   skeleton defaults them to empty for local dev; a production
//   service silently running on those defaults would break the
//   one-live-permit and duplicate-name rules, so wiring without real
//   readers throws at startup instead of issuing blind.
// - POST /permits is serialized through a promise queue. Issuance
//   appends to the in-memory log, then awaits the durable persist;
//   two concurrent requests could otherwise append seq N and N+1 and
//   persist N+1 first, which the store rightly rejects as a divergent
//   history — withholding a signature and burning a nonce for no
//   reason. GETs are not serialized.
// - Request bodies are capped (default 16 KiB; a permit request is a
//   few hundred bytes), must be application/json, and must parse.
//   Oversized/wrong-type/malformed bodies never reach the API.
// - Handler failures return a generic 503; internal messages, stack
//   traces, and filesystem paths never reach the caller.
// - Responses are JSON with nosniff + no-store. The public log is
//   meant to be mirrored from snapshots (issuance_log_store.mjs);
//   this live endpoint is not a cacheable publication channel.
//
// No key material here: `sign` is injected exactly as in the API
// skeleton. No TLS: terminate behind a reverse proxy in production.
// The server is returned un-listened; the caller picks host/port.

import { createServer } from 'node:http';

import { createPermitApi } from './permit_api.mjs';
import { openIssuanceLog } from './issuance_log_store.mjs';

export const DEFAULT_MAX_BODY_BYTES = 16 * 1024;

function sendJson(res, status, json) {
  const payload = JSON.stringify(json);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload),
    'x-content-type-options': 'nosniff',
    'cache-control': 'no-store',
  });
  res.end(payload);
}

function sendError(res, status, code, message) {
  sendJson(res, status, { error: { code, message } });
}

/// Read and JSON-parse a request body under a byte cap. Resolves to
/// { body } or { status, code, message } for a client error; the
/// socket is drained either way so keep-alive stays usable.
function readJsonBody(req, maxBodyBytes) {
  return new Promise((resolve) => {
    const chunks = [];
    let total = 0;
    let overflow = false;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBodyBytes) {
        overflow = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (overflow) {
        resolve({ status: 413, code: 'body_too_large', message: 'request body too large' });
        return;
      }
      const text = Buffer.concat(chunks).toString('utf8');
      if (text.trim() === '') {
        resolve({ status: 400, code: 'invalid_json', message: 'body must be a JSON object' });
        return;
      }
      try {
        resolve({ body: JSON.parse(text) });
      } catch {
        resolve({ status: 400, code: 'invalid_json', message: 'body is not valid JSON' });
      }
    });
    req.on('error', () => {
      resolve({ status: 400, code: 'invalid_json', message: 'could not read request body' });
    });
  });
}

/// Wrap a permit API ({ handle }) in an un-listened node:http server.
export function createPermitHttpServer({ api, maxBodyBytes = DEFAULT_MAX_BODY_BYTES } = {}) {
  if (!api || typeof api.handle !== 'function') {
    throw new TypeError('api must be a permit API with handle()');
  }
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes <= 0) {
    throw new TypeError('maxBodyBytes must be a positive integer');
  }

  // Serializes POST /permits only (see header). The chain itself never
  // rejects: each link resolves after its response is sent.
  let issuanceQueue = Promise.resolve();

  async function dispatch(req, res) {
    const path = String(req.url ?? '/').split('?')[0];
    const method = req.method ?? 'GET';

    if (method === 'POST' && path === '/permits') {
      const contentType = String(req.headers['content-type'] ?? '')
        .split(';')[0]
        .trim()
        .toLowerCase();
      if (contentType !== 'application/json') {
        req.resume();
        sendError(res, 415, 'unsupported_media_type', 'content-type must be application/json');
        return;
      }
      const parsed = await readJsonBody(req, maxBodyBytes);
      if (!('body' in parsed)) {
        sendError(res, parsed.status, parsed.code, parsed.message);
        return;
      }
      const run = issuanceQueue.then(async () => {
        const result = await api.handle({ method, path, body: parsed.body });
        sendJson(res, result.status, result.json);
      });
      issuanceQueue = run.catch(() => {});
      await run;
      return;
    }

    // Everything else (health, public log, 404/405) is the API's call.
    // Drain any stray body so the connection can be reused.
    req.resume();
    const result = await api.handle({ method, path, body: undefined });
    sendJson(res, result.status, result.json);
  }

  const server = createServer((req, res) => {
    dispatch(req, res).catch(() => {
      // Last-resort guard: api.handle already maps its own failures;
      // anything reaching here is an adapter bug or a dead socket.
      if (!res.headersSent && !res.destroyed) {
        sendError(res, 503, 'signer_error', 'issuance unavailable; retry later');
      } else if (!res.destroyed) {
        res.end();
      }
    });
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  return server;
}

/// Production wiring: durable log + API (write-before-release) + HTTP
/// adapter. Required: chainId, permitAddress, sign, logPath,
/// getConsumed, getLaunched — the readers have no defaults here (see
/// header). Optional: authorityPk + authorityPkHash (served at
/// GET /authority-pk; validated against the pinned hash by the API),
/// nowSeconds, policy, screening, maxBodyBytes.
/// Returns { server, api, store } with the server un-listened.
/// Throws if the existing log file is corrupt/tampered (store rule).
export function createPermitService({
  chainId,
  permitAddress,
  sign,
  logPath,
  getConsumed,
  getLaunched,
  authorityPk,
  authorityPkHash,
  nowSeconds,
  policy,
  screening,
  maxBodyBytes,
} = {}) {
  if (typeof sign !== 'function') throw new TypeError('sign must be a function');
  if (typeof logPath !== 'string' || logPath === '') {
    throw new TypeError('logPath must be a non-empty string');
  }
  if (typeof getConsumed !== 'function') {
    throw new TypeError('getConsumed reader is required (no empty default in production wiring)');
  }
  if (typeof getLaunched !== 'function') {
    throw new TypeError('getLaunched reader is required (no empty default in production wiring)');
  }
  if ((authorityPk === undefined) !== (authorityPkHash === undefined)) {
    throw new TypeError('authorityPk and authorityPkHash must be provided together');
  }

  const store = openIssuanceLog(logPath);
  const api = createPermitApi({
    chainId,
    permitAddress,
    sign,
    log: store.log,
    getConsumed,
    getLaunched,
    persistLogEntry: (entry) => store.persist(entry),
    ...(authorityPk !== undefined ? { authorityPk } : {}),
    ...(authorityPkHash !== undefined ? { authorityPkHash } : {}),
    ...(nowSeconds ? { nowSeconds } : {}),
    ...(policy ? { policy } : {}),
    ...(screening ? { screening } : {}),
  });
  const server = createPermitHttpServer({ api, maxBodyBytes });
  return Object.freeze({ server, api, store });
}
