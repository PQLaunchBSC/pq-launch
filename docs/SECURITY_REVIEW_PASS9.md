# Security review pass 9 — permit API HTTP surface + reader alert paths (2026-12-29)

Scope: `tools/permit_http_server.mjs` + `tools/permit_api.mjs` (the
unauthenticated HTTP surface) and `tools/reader_daemon.mjs` alert
delivery. No contract code changed.

## Findings fixed

1. **No CORS: the browser launch flow could never work cross-origin.**
   The static frontend is served from a different origin than the
   permit API, and `POST /permits` with `content-type:
   application/json` triggers a CORS preflight. The adapter answered
   `OPTIONS` with the API's 405 and sent no
   `access-control-allow-origin`, so every browser would block the
   launch request (and the `GET /authority-pk` / `GET /tokens`
   fetches) before it left the page. Fix: the adapter answers
   preflight itself (204, `allow-methods: GET, POST, OPTIONS`,
   `allow-headers: content-type`, max-age 86400) and every JSON
   response carries `access-control-allow-origin: *`. Wide-open CORS
   is safe here by design: the API is unauthenticated open
   application — no cookies or credentials exist for a cross-origin
   caller to abuse, and nothing becomes reachable that a direct
   caller could not already do. Per-address rate limits still apply.

2. **Compromise alarms could be lost forever.** Reconciliation alerts
   had their dedupe key written into reader state and persisted
   *before* `onAlert` was called. If the handler threw, rejected
   asynchronously (an async webhook handler's rejection was also
   unhandled and could take the process down), or the process died
   between persist and delivery, the alarm was deduped away and never
   delivered — the exact failure the alarm exists to prevent. The
   same applied to provider-disagreement / unrecoverable-reorg
   alerts, and running with no handler configured silently marked
   every alarm as seen. Fix: at-least-once delivery. `onAlert` (sync
   or async) is awaited; the dedupe key is recorded only after it
   succeeds, so failures retry on the next poll and historical
   alarms still fire after a handler is wired and the daemon
   restarts. Duplicates are possible (delivery succeeded, persist
   failed); loss is not. `status()` now reports `pendingAlerts`.
   Note: because delivery is awaited inside the poll, `onAlert` must
   enqueue-and-return rather than block on a slow webhook.

3. **Unauthenticated CPU/bandwidth amplification on read endpoints.**
   `GET /health` re-verified the entire issuance hash chain (O(n)
   keccak) on every request, and `GET /permits/log` serialized the
   whole ever-growing log per request. Fix: health caches the
   verdict keyed by (log length, tip hash) and re-verifies only when
   the log grew (the log is append-only in-process, the store
   verifies the full chain at open, and snapshots remain the audit
   channel); the public log is paged via `?after=<seq>&limit=<n>`
   (default 1000, max 5000, response carries `count` + `nextAfter`
   cursor; malformed cursors are 400, a cursor past the tip is an
   empty page). The adapter now forwards the query string to the API.

4. **Oversized uploads were drained without bound.** Past the 16 KiB
   body cap the adapter kept reading and discarding to keep
   keep-alive usable, so one connection could stream forever
   (bounded only by the 30 s request timeout). Fix: draining stops
   at cap + 1 MiB, then the socket is destroyed; the same cap applies
   to stray bodies on non-POST routes and wrong-content-type POSTs.

## Assessed, no change

- **IP-level rate limiting / log spam.** Policy limits are
  per-launcher-address; rotating addresses can still grow the log and
  burn signing CPU. This belongs to the reverse proxy that already
  terminates TLS — it alone knows whether `X-Forwarded-For` can be
  trusted, and guessing wrong either rate-limits everyone behind one
  proxy IP or lets attackers spoof fresh IPs. Hosting choice (CC)
  must include per-IP limits on `POST /permits`.
- **Path handling** is exact-match with no URL decoding, so encoded
  or trailing-slash variants 404 fail-closed. Duplicate JSON keys
  resolve last-wins in `JSON.parse`, but unknown fields are rejected
  and the frontend binds the issue response to the exact request
  (pass 8), so no smuggling path was found. `__proto__` in the body
  is an unknown field and rejected before any spread.
- **Serialized issuance queue** and write-before-release ordering
  re-checked; GETs stay unserialized and read only in-memory state.

## Verification

5 new off-chain cases (log pagination incl. cursor edges and invalid
params; CORS preflight + allow-origin + query plumbing over real
HTTP; unbounded upload cut + server stays up; alert retry across
sync-throw/async-reject then dedupe; no-handler alarms survive
restart). Off-chain suite 94/94 PASS (was 89); `node --check` on web
modules; forge re-run 112/112 PASS (no contract change).
