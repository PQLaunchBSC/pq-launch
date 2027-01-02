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
// - POST /permits and POST /permits/recover are serialized
//   through one promise queue. Issuance appends to the in-memory
//   log, then awaits the durable persist; two concurrent requests
//   could otherwise append seq N and N+1 and persist N+1 first,
//   which the store rightly rejects as a divergent history —
//   withholding a signature and burning a nonce for no reason.
//   Recovery shares the queue: it flushes/persists the same log
//   and claims single-use proofs, so it must not interleave with
//   issuance either. GETs are not serialized.
// - Request bodies are capped (default 16 KiB; a permit request is a
//   few hundred bytes), must be application/json, and must parse.
//   Oversized/wrong-type/malformed bodies never reach the API.
// - Handler failures return a generic 503; internal messages, stack
//   traces, and filesystem paths never reach the caller.
// - Responses are JSON with nosniff + no-store. The public log is
//   meant to be mirrored from snapshots (issuance_log_store.mjs);
//   this live endpoint is not a cacheable publication channel.
// - CORS is wide open (`access-control-allow-origin: *`, preflight
//   answered here): the static frontend is served from a different
//   origin than this API, and POST /permits with a JSON content
//   type triggers a preflight that would otherwise block the
//   launch flow in every browser. Safe here because the API holds
//   no cookies or ambient credentials: issuance requires a wallet
//   ownership proof over the exact request (permit_ownership.mjs),
//   which a cross-origin caller cannot produce without the
//   launcher's own wallet signature. Per-address rate limits still
//   apply; IP-level rate limiting belongs to the reverse proxy (it
//   alone knows whether X-Forwarded-For can be trusted).
// - The issuance queue is bounded (pass 18, default 64 pending):
//   an unbounded queue let a flood of valid POSTs accumulate parsed
//   bodies + pending signatures in memory behind one slow persist,
//   each eventually burning signer work. Past the bound the answer
//   is 429, not a longer queue (checked before the body is read,
//   pass 24, and again after parsing). A client that disconnects while
//   queued is skipped at dequeue time — issuing for a gone caller
//   would burn its nonce/rate-limit slot for a signature nobody
//   receives. (Disconnect *during* issuance cannot be undone; the
//   log entry stands and the signature is simply never delivered.)
// - Oversized bodies are drained only up to a hard cap, then the
//   socket is destroyed: draining an unbounded upload to keep
//   keep-alive usable would let one connection stream forever
//   (requestTimeout is the only other bound).
// - Expect: 100-continue is answered here, not by Node (pass 48):
//   without a checkContinue listener Node sends 100 Continue before
//   dispatch runs, inviting the upload the 415 / queue-full 429
//   pre-checks exist to refuse unread. 100 is written only after
//   those checks pass, immediately before the body is read; every
//   other route answers finally without inviting a body.
// - Socket inactivity is bounded (pass 48): headersTimeout /
//   requestTimeout only cover receiving the request, so a handler
//   that never settles (hung async provider, stuck persist) pinned
//   its socket forever and 256 such requests exhausted
//   maxConnections, health included. server.timeout cuts a socket
//   idle for 60s; a queued permit cut this way is skipped at
//   dequeue (res.destroyed), so no slot burns.
//
// No key material here: `sign` is injected exactly as in the API
// skeleton. No TLS: terminate behind a reverse proxy in production.
// The server is returned un-listened; the caller picks host/port.

import { createServer } from 'node:http';

import { createPermitApi } from './permit_api.mjs';
import { openIssuanceLog } from './issuance_log_store.mjs';
// Re-exported for existing callers/tests (pass 54: the scanner
// itself moved to the json_strict.mjs leaf module).
export { hasDuplicateObjectKeys } from './json_strict.mjs';

export const DEFAULT_MAX_BODY_BYTES = 16 * 1024;
export const DEFAULT_MAX_QUEUED_PERMITS = 64;
// Hard ceiling for maxBodyBytes (pass 24): the option had no upper
// bound, so a misconfigured caller could re-enable unbounded body
// buffering (chunks accumulate up to the cap) that the default
// exists to prevent. A permit request is a few hundred bytes;
// 1 MiB is already generous.
const MAX_BODY_BYTES_LIMIT = 1024 * 1024;
// Drain allowance past the body cap before the socket is cut.
const DRAIN_ALLOWANCE_BYTES = 1024 * 1024;

function sendJson(res, status, json) {
  if (res.destroyed || res.writableEnded) return;
  const payload = JSON.stringify(json);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload),
    'x-content-type-options': 'nosniff',
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
  });
  res.end(payload);
}

function sendPreflight(res) {
  if (res.destroyed || res.writableEnded) return;
  res.writeHead(204, {
    'content-length': 0,
    'x-content-type-options': 'nosniff',
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'content-type',
    'access-control-max-age': 86400,
  });
  res.end();
}

/// Drain a request body we are not reading, cutting the socket if
/// it streams past the allowance (see header).
function drainCapped(req, maxBodyBytes) {
  let total = 0;
  req.on('data', (chunk) => {
    total += chunk.length;
    if (total > maxBodyBytes + DRAIN_ALLOWANCE_BYTES) req.destroy();
  });
  req.on('error', () => {});
  req.resume();
}

function sendError(res, status, code, message) {
  sendJson(res, status, { error: { code, message } });
}

/// True iff the top-level JSON object repeats a key (pass 13).
/// JSON.parse silently keeps the last duplicate, so
/// {"name":"Binance","name":"Cat"} and the reverse mean different
/// things to a first-wins layer (proxy, WAF, audit log) than to this
/// parser — and screening/signing must never disagree with any other
/// reader about what was requested. Keys are compared after escape
/// decoding ("na\u006de" duplicates "name"). Only the top level is
/// scanned: nested values are type-rejected by the API anyway. The
/// text is already known to parse, so the scanner may assume
/// well-formed JSON and only tracks strings/nesting.
export function hasDuplicateTopLevelKeys(text) {
  let i = 0;
  const n = text.length;
  const skipWs = () => {
    while (i < n && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++;
  };
  const readString = (collect = true) => {
    // text[i] === '"'; returns the decoded string when collecting
    // (top-level keys), or null when only skipping a value.
    // Pass 34: skipped values used to be built character by
    // character and thrown away — a 1 MiB string value (the
    // maxBodyBytes ceiling) cost ~65 ms of event-loop time in
    // this scan alone, on top of JSON.parse. Skipping only needs
    // escape awareness so an escaped quote cannot end the string
    // early; collecting slices the common no-escape key directly.
    i++;
    const start = i;
    let hasEscape = false;
    while (i < n && text[i] !== '"') {
      if (text[i] === '\\') {
        hasEscape = true;
        i += 2;
      } else {
        i++;
      }
    }
    const raw = collect && !hasEscape ? text.slice(start, i) : null;
    i++; // closing quote
    if (!collect) return null;
    if (!hasEscape) return raw;
    let out = '';
    let j = start;
    const end = i - 1;
    while (j < end) {
      if (text[j] === '\\') {
        const esc = text[j + 1];
        if (esc === 'u') {
          out += String.fromCharCode(parseInt(text.slice(j + 2, j + 6), 16));
          j += 6;
        } else {
          out += { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }[esc] ?? esc;
          j += 2;
        }
      } else {
        out += text[j];
        j++;
      }
    }
    return out;
  };
  const skipValue = () => {
    skipWs();
    if (text[i] === '"') {
      readString(false);
      return;
    }
    if (text[i] === '{' || text[i] === '[') {
      let depth = 0;
      while (i < n) {
        if (text[i] === '"') {
          readString(false);
          continue;
        }
        if (text[i] === '{' || text[i] === '[') depth++;
        else if (text[i] === '}' || text[i] === ']') {
          depth--;
          i++;
          if (depth === 0) return;
          continue;
        }
        i++;
      }
      return;
    }
    while (i < n && !',}] \t\n\r'.includes(text[i])) i++;
  };

  skipWs();
  if (text[i] !== '{') return false;
  i++;
  const seen = new Set();
  skipWs();
  if (text[i] === '}') return false;
  while (i < n) {
    skipWs();
    if (text[i] !== '"') return false; // unreachable on parsed JSON
    const key = readString();
    if (seen.has(key)) return true;
    seen.add(key);
    skipWs();
    i++; // ':'
    skipValue();
    skipWs();
    if (text[i] === ',') {
      i++;
      continue;
    }
    break;
  }
  return false;
}

/// Read and JSON-parse a request body under a byte cap. Resolves to
/// { body } or { status, code, message } for a client error; the
/// socket is drained either way so keep-alive stays usable.
function readJsonBody(req, maxBodyBytes) {
  return new Promise((resolve) => {
    const chunks = [];
    let total = 0;
    let overflow = false;
    let settled = false;
    const done = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBodyBytes + DRAIN_ALLOWANCE_BYTES) {
        // Far past any legitimate body: cut the socket instead of
        // draining an unbounded upload. No response can be sent.
        req.destroy();
        done({ destroyed: true });
        return;
      }
      if (total > maxBodyBytes) {
        overflow = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (overflow) {
        done({ status: 413, code: 'body_too_large', message: 'request body too large' });
        return;
      }
      // Strict UTF-8 (pass 13): Buffer.toString('utf8') silently
      // substitutes U+FFFD for invalid bytes, so a name containing
      // e.g. 0xFF was signed as a different (mangled) name than the
      // caller sent. Reject instead of guessing.
      let text;
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
      } catch {
        done({ status: 400, code: 'invalid_json', message: 'body is not valid UTF-8' });
        return;
      }
      if (text.trim() === '') {
        done({ status: 400, code: 'invalid_json', message: 'body must be a JSON object' });
        return;
      }
      let body;
      try {
        body = JSON.parse(text);
      } catch {
        done({ status: 400, code: 'invalid_json', message: 'body is not valid JSON' });
        return;
      }
      if (body !== null && typeof body === 'object' && !Array.isArray(body) && hasDuplicateTopLevelKeys(text)) {
        done({ status: 400, code: 'invalid_json', message: 'body has duplicate keys' });
        return;
      }
      done({ body });
    });
    req.on('error', () => {
      done({ status: 400, code: 'invalid_json', message: 'could not read request body' });
    });
    // Client vanished mid-body: 'end'/'error' may never fire, and a
    // dispatch hanging until requestTimeout holds the connection
    // slot for nothing (pass 18). 'close' also fires after a normal
    // 'end'; the settled guard makes that a no-op.
    req.on('close', () => done({ destroyed: true }));
  });
}

/// Reject unknown factory options (pass 29): destructuring used
/// to silently drop a typo'd option (`maxQueuedPermit`,
/// `polciy`), so the service ran on defaults the operator thought
/// they had replaced. Same rule as createPermitApi.
function rejectUnknownOptions(options, allowed, factory) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError(`${factory} options must be an object`);
  }
  for (const key of Object.keys(options)) {
    if (!allowed.has(key)) throw new TypeError(`unknown ${factory} option: ${key}`);
  }
}

/// Wrap a permit API ({ handle }) in an un-listened node:http server.
export function createPermitHttpServer(options = {}) {
  rejectUnknownOptions(
    options,
    new Set(['api', 'maxBodyBytes', 'maxQueuedPermits']),
    'createPermitHttpServer',
  );
  const {
    api,
    maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
    maxQueuedPermits = DEFAULT_MAX_QUEUED_PERMITS,
  } = options;
  if (!api || typeof api.handle !== 'function') {
    throw new TypeError('api must be a permit API with handle()');
  }
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1 ||
      maxBodyBytes > MAX_BODY_BYTES_LIMIT) {
    throw new TypeError(
      `maxBodyBytes must be an integer in [1, ${MAX_BODY_BYTES_LIMIT}]`);
  }
  if (!Number.isInteger(maxQueuedPermits) || maxQueuedPermits < 1 || maxQueuedPermits > 10000) {
    throw new TypeError('maxQueuedPermits must be an integer in [1, 10000]');
  }

  // Serializes POST /permits + /permits/recover only (see header). The chain itself never
  // rejects: each link resolves after its response is sent.
  // pendingPermits counts running + queued, bounded by
  // maxQueuedPermits (pass 18).
  let issuanceQueue = Promise.resolve();
  let pendingPermits = 0;

  async function dispatch(req, res, expectContinue = false) {
    const rawUrl = String(req.url ?? '/');
    const qIndex = rawUrl.indexOf('?');
    const path = qIndex === -1 ? rawUrl : rawUrl.slice(0, qIndex);
    const query = qIndex === -1 ? '' : rawUrl.slice(qIndex + 1);
    const method = req.method ?? 'GET';

    // CORS preflight never reaches the API (see header).
    if (method === 'OPTIONS') {
      drainCapped(req, maxBodyBytes);
      sendPreflight(res);
      return;
    }

    if (method === 'POST' && (path === '/permits' || path === '/permits/recover')) {
      const contentTypeParts = String(req.headers['content-type'] ?? '').split(';');
      const contentType = contentTypeParts[0].trim().toLowerCase();
      // Charset disagreement (pass 34): parameters were ignored, so
      // `application/json; charset=utf-16` was accepted and the body
      // then decoded as UTF-8 — the bytes signed/screened were not
      // the text the caller declared. Only UTF-8 (the decoder used
      // below) is accepted; other parameters stay ignored.
      const badCharset = contentTypeParts.slice(1).some((part) => {
        const eq = part.indexOf('=');
        if (eq === -1) return false;
        if (part.slice(0, eq).trim().toLowerCase() !== 'charset') return false;
        const value = part.slice(eq + 1).trim().toLowerCase().replace(/^"|"$/g, '');
        return value !== 'utf-8' && value !== 'utf8';
      });
      if (contentType !== 'application/json' || badCharset) {
        drainCapped(req, maxBodyBytes);
        sendError(res, 415, 'unsupported_media_type', 'content-type must be application/json');
        return;
      }
      // Queue bound pre-check (pass 24): when issuance is already
      // saturated, refuse before reading/parsing the body instead
      // of doing that work for a request that will only 429. The
      // post-parse check below remains authoritative — requests
      // that pass here concurrently can still fill the queue while
      // their bodies are in flight.
      if (pendingPermits >= maxQueuedPermits) {
        drainCapped(req, maxBodyBytes);
        sendError(res, 429, 'rate_limited', 'issuance queue full; retry later');
        return;
      }
      // Pre-checks passed: only now invite the body (pass 48).
      if (expectContinue) res.writeContinue();
      const parsed = await readJsonBody(req, maxBodyBytes);
      if (parsed.destroyed) return; // socket cut for unbounded upload
      if (!('body' in parsed)) {
        sendError(res, parsed.status, parsed.code, parsed.message);
        return;
      }
      if (pendingPermits >= maxQueuedPermits) {
        sendError(res, 429, 'rate_limited', 'issuance queue full; retry later');
        return;
      }
      pendingPermits++;
      const run = issuanceQueue.then(async () => {
        try {
          // Gone while queued: do not issue/recover (see header).
          if (res.destroyed) return;
          const result = await api.handle({ method, path, body: parsed.body, query });
          sendJson(res, result.status, result.json);
        } finally {
          pendingPermits--;
        }
      });
      issuanceQueue = run.catch(() => {});
      await run;
      return;
    }

    // Everything else (health, public log, 404/405) is the API's call.
    // Drain any stray body so the connection can be reused.
    drainCapped(req, maxBodyBytes);
    const result = await api.handle({ method, path, body: undefined, query });
    sendJson(res, result.status, result.json);
  }

  const onRequest = (expectContinue) => (req, res) => {
    dispatch(req, res, expectContinue).catch(() => {
      // Last-resort guard: api.handle already maps its own failures;
      // anything reaching here is an adapter bug or a dead socket.
      if (!res.headersSent && !res.destroyed) {
        sendError(res, 503, 'signer_error', 'issuance unavailable; retry later');
      } else if (!res.destroyed) {
        res.end();
      }
    });
  };
  const server = createServer(onRequest(false));
  // Without this listener Node auto-sends 100 Continue before
  // dispatch (pass 48, see header); with it, dispatch decides.
  server.on('checkContinue', onRequest(true));
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  // Socket inactivity bound (pass 48, see header). 60s is far past
  // a full queue drain (64 x ownership recovery + ML-DSA sign +
  // fsync, seconds) and past any paged response to a live client;
  // it only cuts sockets whose handler never settles.
  server.timeout = 60_000;
  // Explicit socket bounds (pass 21): Node's defaults leave
  // maxConnections unbounded, so a connection flood behind the proxy
  // could exhaust file descriptors before any queue bound applies.
  // 256 concurrent sockets is far above legitimate launch traffic;
  // excess connections are refused by Node, not queued in-process.
  server.maxConnections = 256;
  server.keepAliveTimeout = 5_000;
  return server;
}

/// Production wiring: durable log + API (write-before-release) + HTTP
/// adapter. Required: chainId, permitAddress, sign, logPath,
/// getConsumed, getLaunched — the readers have no defaults here (see
/// header). Optional: authorityPk + authorityPkHash (served at
/// GET /authority-pk; validated against the pinned hash by the API),
/// nowSeconds, policy, screening, maxBodyBytes, maxQueuedPermits.
/// Returns { server, api, store } with the server un-listened.
/// Throws if the existing log file is corrupt/tampered (store rule).
export function createPermitService(options = {}) {
  // Before anything else (pass 29): an unknown option is an
  // operator typo, and it must fail before the log file is opened
  // or any default silently takes its place.
  rejectUnknownOptions(
    options,
    new Set([
      'chainId', 'permitAddress', 'sign', 'logPath', 'getConsumed',
      'getLaunched', 'authorityPk', 'authorityPkHash', 'nowSeconds',
      'policy', 'screening', 'maxBodyBytes', 'maxQueuedPermits',
    ]),
    'createPermitService',
  );
  const {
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
    maxQueuedPermits,
  } = options;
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
  // Explicit null is a config error, not "unset" (pass 26): the
  // truthiness spreads below used to swallow policy/screening/
  // nowSeconds nulls (and 0) into silent defaults, bypassing the
  // API's own startup validation — a mistyped wiring served with a
  // different policy/clock/screen than the operator wrote.
  for (const [name, value] of [
    ['authorityPk', authorityPk],
    ['authorityPkHash', authorityPkHash],
    ['nowSeconds', nowSeconds],
    ['policy', policy],
    ['screening', screening],
  ]) {
    if (value === null) throw new TypeError(`${name} must not be null (omit it for the default)`);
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
    // openIssuanceLog verified the full chain above (pass 26).
    logVerifiedAtOpen: true,
    persistedLogSeq: () => store.persistedSeq,
    ...(authorityPk !== undefined ? { authorityPk } : {}),
    ...(authorityPkHash !== undefined ? { authorityPkHash } : {}),
    ...(nowSeconds !== undefined ? { nowSeconds } : {}),
    ...(policy !== undefined ? { policy } : {}),
    ...(screening !== undefined ? { screening } : {}),
  });
  const server = createPermitHttpServer({
    api,
    maxBodyBytes,
    ...(maxQueuedPermits !== undefined ? { maxQueuedPermits } : {}),
  });
  return Object.freeze({ server, api, store });
}
