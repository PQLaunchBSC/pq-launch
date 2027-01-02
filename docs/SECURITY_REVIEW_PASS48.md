# Security review pass 48 — HTTP/service entrypoint residuals, keccak snapshot

Date: 2027-01-02 00:00 CST. Scope: `tools/permit_http_server.mjs`
and `tools/permit_service_main.mjs` after the pass-45 ownership
proof landed (request body / timeouts / concurrency / log leakage
/ shutdown), plus `tools/keccak.mjs` and the provider-error path in
`tools/reader_daemon.mjs`. Every finding reproduced before fixing
(raw-socket probes and throwaway scripts, now regression tests).

## Findings fixed

1. **Hung handler pinned its socket forever**
   (`tools/permit_http_server.mjs`): `headersTimeout` /
   `requestTimeout` only cover receiving the request, and
   `server.timeout` was Node's default 0 (disabled). A handler
   that never settles (hung async provider behind GET /tokens, a
   stuck persist inside the issuance queue) held its socket
   indefinitely — verified live: socket still open 3.5s after a
   1s `requestTimeout`. 256 such requests exhaust
   `maxConnections`, health included. Socket inactivity is now
   bounded at 60s, far past a full queue drain (64 x ownership
   recovery ~5ms + ML-DSA sign ~22ms measured + fsync) and past
   any paged response; a queued permit cut this way is skipped at
   dequeue (`res.destroyed`), so no slot burns.
2. **Node auto-sent 100 Continue before the pre-checks**: without
   a `checkContinue` listener, Node answers `Expect: 100-continue`
   itself, before dispatch — so a wrong-content-type or
   queue-full POST was told to upload the very body the 415 / 429
   pre-checks (pass 24) exist to refuse unread (verified raw:
   `100 Continue` then `415`). Dispatch now owns the decision:
   100 is written only after content-type and queue checks pass,
   immediately before the body is read; GET / OPTIONS / refused
   POSTs answer finally without inviting a body. A valid Expect
   POST still gets its 100 and is served.
3. **RPC duplicate check still had equivalent spellings**
   (`tools/permit_service_main.mjs`): pass 25 deduped after URL
   normalization, but `https://rpc.example.com` +
   `https://rpc.example.com./` (trailing root dot, same DNS name)
   and `http://127.0.0.1:8545` + `http://localhost:8545` (and
   `[::1]`) still counted as independent providers, so the daemon
   could cross-check one endpoint against itself. The dedupe key
   now canonicalizes the trailing dot and loopback aliases; the
   configured URL is kept as written for fetching.
   Percent-encoded path spellings stay distinct — whether they
   are the same endpoint is the server's call.
4. **Provider error text could forge operator log lines**
   (`tools/reader_daemon.mjs`): the RPC error message was
   length-capped (pass 15) but kept its newlines, so a hostile or
   misconfigured endpoint returning
   `down\n[pqlaunch] ALERT {...}` wrote a forged alert line into
   the poll-failure log and `status().lastError` (reproduced).
   Provider text (RPC error message and fetch failure) is now
   flattened to one line at the source, and the service's
   `onError` log sink flattens again for every error source.
5. **Bind-error listener lingered after listen**
   (`tools/permit_service_main.mjs`): the `once('error', reject)`
   from `listen()` was never removed on success, so the first
   post-listen server error (e.g. an accept failure) was silently
   swallowed and the second crashed the process unlogged. The
   listener is removed on success and a permanent logger is
   attached instead: post-listen errors are logged, not fatal,
   not silent.
6. **keccak/bytesToHex trusted subclass shape**
   (`tools/keccak.mjs`): `bytesToHex` spread its input, so a
   `Uint8Array` subclass with an iterator yielding `[256, -1]`
   re-opened the invalid-hex hole pass 28 closed (`0x100-1`);
   `keccak256` read `input.length`, so a shadowed `length` own
   property (999 on a 3-byte array) hashed 999 mostly-zero bytes
   instead of the array's bytes. Both now snapshot through the
   TypedArray constructor, which copies the internal elements
   and ignores iterator/length overrides. A Proxy around a
   Uint8Array still passes `instanceof` but throws on the copy,
   fail-closed.
7. **Pass-47 doc failed its own docs test**: the full suite at
   the start of this pass was red — `docs/SECURITY_REVIEW_PASS47.md`
   named a nonexistent repo path in backticks (the untracked-file
   fixture example), which the pass-47 link-rot check rejects.
   The example is reworded; the suite is green again.

## Assessed, no change

- Shutdown drain: `server.close` already waits for active
  connections, forcing only after 5s — an in-flight issuance
  finishing inside that window delivers its response before the
  final snapshot; one stuck past 5s is cut, queued permits are
  skipped without burning slots, and a torn log tail is handled
  at next open (pass 41). Waiting indefinitely on a hung fsync
  would be worse.
- HEAD on known routes stays 405 (assessed passes 24/29);
  re-verified Node suppresses the response body for HEAD, so
  keep-alive framing is safe.
- Non-`100-continue` Expect values get Node's automatic 417.
- Final-snapshot publish failure at shutdown stays log-only
  (pass-30 decision); startup publish remains strict.

## Tests

4 new off-chain cases. Forge **116/116 PASS**; off-chain
**253 pass + 1 skipped / 254** (was 249 + 1 / 250 at pass 47,
with the docs-consistency case failing at HEAD per finding 7);
`node --check web/app.mjs`; local anvil smoke passed
(`SMOKE OK`, replay reverted `NonceAlreadyUsed`). No token
issued, no money spent, nothing deployed to mainnet, nothing
synced to GitHub this round (pass 40–48 await sync; PLAN.md
mainnet platform address still uncommitted locally).
