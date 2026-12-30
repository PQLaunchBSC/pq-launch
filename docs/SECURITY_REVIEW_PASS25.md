# Security review pass 25 — production entrypoint residuals + alert delivery

Scope: `tools/permit_service_main.mjs` (pass-21 composition),
`tools/reader_daemon.mjs` alert path and JSON-RPC client.
Date: 2026-12-31. No contract code changed. Every finding was
reproduced before fixing.

## 1. Hung alert handler wedged the reader daemon forever

Provider calls are time-bounded at the daemon level since pass 15,
but `deliverAlert` awaited `onAlert` unbounded. A handler that
never settles (dead webhook socket, stuck queue) wedged the
in-flight poll, and `pollOnce` kept returning the stuck promise —
the daemon could never recover even after the handler's backend
came back, and freshness stayed closed (reproduced: poll still
pending after 500 ms against a never-resolving handler).
Delivery is now bounded by `alertTimeoutMs` (default 15 s, above
the service webhook's own 10 s abort); a timeout counts as not
delivered, so the alert retries next poll under the existing
at-least-once rule, and a late rejection from the original
attempt is swallowed instead of surfacing as unhandled.

## 2. Entry-point config accepted operator typos it exists to catch

The pass-21 entrypoint is the one composition whose job is
refusing ambiguous wiring, but several classes still passed
(all reproduced):

- **Any chain id.** Only 56 was gated, so `PQ_CHAIN_ID=1` started
  happily and signed permits bound to a chain this deployment
  does not exist on; with `PQ_ALLOW_TEST_SEED=1` the public seed
  would sign there too. Now the same allowlist as the deploy
  script: 97 / 31337 / 56 (+ `PQ_ALLOW_MAINNET=1`).
- **Duplicate RPCs after normalization.** The duplicate check ran
  on raw strings, so `https://a.example.com` +
  `https://A.example.com:443/` (and fragment-only variants)
  passed as two providers while normalizing to one endpoint —
  the daemon cross-checked a provider against itself. Dedupe now
  runs on normalized URLs, fragments stripped.
- **File-role collisions.** Seed/log/state/snapshot paths were
  accepted independently: log == state corrupts both stores,
  snapshot == seed makes the first publish rename over (destroy)
  the authority seed, log == seed appends JSONL to the seed.
  Resolved paths (including the predictable `.tmp` siblings) must
  now differ, and existing files are inode-checked at runtime so
  symlink/hardlink aliases refuse startup before anything appends.
- **Public bind by typo.** Any `PQ_HOST` was accepted, so
  `PQ_HOST=0.0.0.0` silently exposed the plaintext,
  un-rate-limited API that the design puts behind a reverse
  proxy. Non-loopback now needs `PQ_ALLOW_PUBLIC_BIND=1`, the
  same explicit-confirm pattern as mainnet/test-seed.
- **Zero confirmations** read the unfinalized head as final.
  Minimum is now 1; the exact depth stays an operator/CC choice.
- **IPv6 loopback refused** (availability, inverse bug):
  `URL.hostname` keeps brackets (`[::1]`), so the loopback list's
  bare `::1` never matched and `http://[::1]:8545` was refused.

## 3. Seed-file check-then-read race

`readSeedFile` lstat-checked the path, then `readFileSync(path)`
read whatever the path pointed at a moment later — a symlink
swapped in between was followed despite the guard. It now opens
with `O_NOFOLLOW` and fstats the descriptor.

## 4. Shutdown/listen lifecycle

- `shutdown()` was flag-idempotent: a second call resolved
  immediately while the first was still closing, so in `main()` a
  SIGINT during a SIGTERM shutdown called `process.exit(0)`
  before the final snapshot publish and connection drain. It is
  now promise-idempotent; repeat calls return the same shutdown.
- A failed `listen()` (e.g. EADDRINUSE) left the reader polling
  and alerting behind a runtime that never served. It now stops
  the daemon on bind failure, and `listen()` after shutdown
  refuses.

## 5. Unread response bodies pinned sockets

The alert webhook and the JSON-RPC client's non-OK path left
response bodies unread, holding sockets until GC — a failing
provider/webhook is retried every poll. Bodies are now cancelled
before returning/throwing. `createJsonRpcClient` also validates
`timeoutMs` itself (past 2^31-1 `AbortSignal.timeout` throws a
bare RangeError; at <= 0 it fires immediately).

## Assessed, no change

- Two RPC URLs on one origin with different query-string API keys
  may still be one provider; that is not provable from the URL
  (distinct keys can be distinct tenants/gateways), so provider
  independence remains an operator duty, as documented.
- Alert attempts stay sequential: each is time-bounded, and
  stopping a batch after the first failure would keep later
  compromise alarms from even reaching stderr while a webhook is
  down. Freshness fails closed meanwhile.
- `PQ_PORT=0` (ephemeral) stays allowed for tests/embedders; the
  chosen port is logged at startup.
- Snapshot-publish failure at shutdown still only logs: the
  snapshot is a public mirror of the durable log, which remains
  the source of truth on disk.

## Tests

3 new cases (config guards; log-symlink-to-seed runtime refusal +
shutdown promise identity; hung alert handler timeout/retry).
Off-chain suite **155/155 PASS** (was 152); `node --check
web/app.mjs`; local anvil smoke passed unchanged. No contract
code changed, forge results stand (113/113 at pass 22).
