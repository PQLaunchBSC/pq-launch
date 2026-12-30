# Security review pass 21 — production process entrypoint + HTTP socket bounds

Scope: new `tools/permit_service_main.mjs` (+ tests),
`tools/permit_http_server.mjs` (socket bounds),
`docs/PERMIT_ISSUANCE.md`, `README.md`. Date: 2026-12-30.
No contract code changed.

## Gap closed: nothing composed the pieces

Every issuance component existed — reader daemon, durable log store,
permit API, HTTP adapter, ML-DSA-65 signer — but only tests wired
them together. Hand-wiring at deploy time is where fail-open
mistakes happen (empty readers, wrong seed, mainnet by typo), so
`tools/permit_service_main.mjs` is now the one production
composition, configured only via `PQ_*` environment variables
(required set + defaults documented in the module header and
`docs/PERMIT_ISSUANCE.md`).

Fail-closed startup rules:

1. **Unknown `PQ_*` variables throw** — a typo'd flag must not
   silently mean "not set".
2. **Mainnet guard**: chain 56 requires `PQ_ALLOW_MAINNET=1` (same
   rule as the deploy script, pass 13). The public Chapel test seed
   requires `PQ_ALLOW_TEST_SEED=1` and is refused on mainnet even
   then; an all-zero seed is always refused.
3. **Seed from a file, never env** (env leaks via `/proc`, crash
   dumps, container inspect): no symlinks, no group/other permission
   bits, exactly 32 bytes of hex. The seed buffer is zeroed after
   keygen; neither seed nor secret key is ever logged.
4. **Derived-key pin check**: the authority public key derived from
   the seed must hash to `PQ_AUTHORITY_PK_HASH` before anything
   listens, plus a sign+verify self-test — serving permits from the
   wrong key would burn every launcher's rate-limit slot on
   signatures `LaunchPermit` rejects.
5. **HTTPS-only RPC/webhook URLs** (http for loopback only, no
   embedded credentials): a plaintext RPC lets a network attacker
   feed the reader a fake chain view. Duplicate RPC URLs refuse
   startup — they would fake provider agreement by cross-checking a
   provider against itself. URLs are never logged (API keys).
6. **Staleness sanity**: `PQ_STALENESS_MS` must exceed
   confirmations × 3s + poll interval, or the pass-20
   finalized-block age gate can never open and the service 503s
   forever with no obvious cause.
7. **Alerts**: always stderr; optional webhook in addition, and a
   webhook failure throws into the daemon so at-least-once delivery
   retries instead of dropping a compromise alarm.
8. **Lifecycle**: loopback bind by default (TLS + per-IP limits at
   the reverse proxy, pass 9); issuance stays 503 until the reader
   is fresh, so listening before the first poll is safe; periodic
   snapshot publication when configured; SIGTERM/SIGINT stop
   polling, close HTTP (forced after 5s), publish a final snapshot.

## HTTP residual

Node leaves `maxConnections` unbounded by default: a connection
flood behind the proxy could exhaust file descriptors before the
pass-18 issuance-queue bound ever applies. The adapter now sets
`maxConnections = 256` and an explicit `keepAliveTimeout = 5s`
alongside the existing header/request timeouts.

## Tests

5 new cases in `tools/permit_service_main.test.mjs` (config guards,
seed-file guards, wrong-hash/test-seed startup refusal, and a live
listen test: `/health` ok, `/authority-pk` served, `POST /permits`
503 with nothing signed while the reader is stale). Off-chain suite
**145/145 PASS** (was 140); `node --check web/app.mjs`; local anvil
smoke passed unchanged. No contract code changed, forge results
stand (112/112).

## Not done

Hosting choice (VPS/domain, proxy rate limits, snapshot publication
target) and the production key ceremony remain CC decisions; no
process is running anywhere, no token issued, no money spent,
nothing deployed to mainnet.
