# Security review pass 30 — entrypoint residuals, reader poll/alert residuals

Scope: `tools/permit_service_main.mjs`, `tools/reader_daemon.mjs`
(plus the reconciliation entry points in
`tools/consumed_nonce_reader.mjs` and
`tools/launched_token_index.mjs`). Date: 2026-12-31. No contract
code changed. Every finding was reproduced before fixing.

## 1. Every poll re-verified the whole issuance log, twice

Reconciliation re-hashed the entire issuance-log chain in both
cores on every poll, and the production wiring copied the whole
log (`log.entries`) to feed it. Against a synthetic 20k-entry
history a poll with no new blocks took ~20.6 s — longer than the
15 s poll interval, all of it event-loop-blocking — so as
launches accumulate the reader starves issuance and health
behind its own compromise check, and the freshness gate ages
while a poll is still running.

- The daemon caches the last *committed* reconciliation keyed by
  event-set version + log length/tip (the tip hash chains every
  earlier entry, so length+tip identify the history). Unchanged
  polls skip reconciliation entirely; undelivered alerts retry
  from the cache. The cache is promoted only at commit, so a
  poll that fails after reconciling cannot leave an entry a
  different event set would inherit.
- On a cache miss the cores verify only the segment appended
  since the cached prefix (`verifiedLogPrefix`, checked against
  the entries actually passed; a shrunk or re-tipped log gets no
  prefix and is verified in full). A broken appended segment
  still fails closed.
- The launched-index rebuild is skipped for the exact launched
  set a previous committed poll (or the state loader) already
  validated, and the entrypoint memoizes the log-entries copy by
  length+tip. Repeat polls at 20k history now take ~0.3 s.

## 2. Block hashes trusted the primary alone

Finalized head, `eth_getLogs`, and metadata `eth_call` were
cross-checked across providers, but checkpoint verification, the
reorg walk-back, event placement, and the new checkpoint hash
read only the primary. A primary returning the stored checkpoint
hash suppressed reorg detection while every other provider
reported a different canonical hash at that block; the orphaned
events stayed served as fresh. All trusted block hashes now
require provider agreement (`provider_block_disagreement` alert,
issuance paused), like every other provider inconsistency.

## 3. Mid-poll alerts re-fired every poll and leaked pending keys

Finalized-head and log disagreement dedupe keys embedded the
finalized block / scan range, both of which advance every poll:
one continuing disagreement alerted once per poll (webhook and
stderr spam, `alertedKeys` growing without bound in persisted
state), and with delivery failing, `pendingAlerts` grew by one
per poll for the same alarm. Dedupe keys are now per-episode
(stable while the condition persists) and are pruned by the next
successful poll, so a later episode alerts again instead of
being deduped away forever. Legacy volatile keys match the same
prefixes and are pruned on the next success.

## 4. Entrypoint lifecycle and snapshot wiring

- Concurrent `listen()` calls each bound, logged, published, and
  armed a snapshot timer; shutdown cleared only the last timer,
  so a leaked timer kept publishing snapshots after shutdown.
  `listen()` is now promise-idempotent like `shutdown()` (a
  failed attempt clears the cache so retry still works).
- `shutdown()` during an in-flight `listen()` left the listen
  promise unsettled forever. Shutdown now serializes after the
  bind, then closes; both settle, nothing stays listening.
- A configured snapshot path in a missing directory logged an
  error per publish while the service ran on without its public
  anchor — the health-ok/never-works wiring passes 26/28 removed
  for the log and state paths. The initial snapshot must now
  publish before anything polls or listens, or startup refuses;
  periodic/final publishes stay log-only so a transient failure
  cannot kill a running service.
- `PQ_HOST=[::1]` passed the loopback check but Node cannot bind
  the bracketed form (`ENOTFOUND`); `LOCALHOST` is loopback yet
  demanded the public-bind confirm. Both spellings normalize.

## 5. Wiring typos, range recovery, error echo

- Unknown options were still silently dropped by
  `createReaderDaemon` (`getLogEntry` disabled compromise alarms,
  `statepath` made the daemon in-memory-only), `createJsonRpcClient`
  (`timeoutMS`), and `createPermitServiceRuntime` (`rpcOverride`
  fell back to the real RPC URLs) — the pass-29 factory class,
  extended to the remaining factories, with shape checks for
  `nowMs`/`fetchImpl`/`logger`/`rpcsOverride`.
- `eth_getLogs` range halving was permanent: one transient
  provider error shrank every later scan, and a few errors
  pinned the daemon at 1-block ranges (thousands of sequential
  RPCs to catch up). The range now grows back toward `maxRange`
  after a poll that needed no halving; a provider with a real
  cap re-halves at the cost of one failed call per growth.
- `parseQuantity` echoed the provider's malformed value verbatim
  into the error message — megabytes inside the response cap,
  landing in `status().lastError` and the operator log every
  poll. The message now carries type + length only.

## Assessed, no change

- Initial catch-up is still one unbounded poll: a startBlock far
  behind the finalized head scans in a single `pollOnce` with no
  incremental checkpoint, so a restart mid-catch-up rescans and
  the first poll after restart pays one full reconciliation
  verification (~20 s at 20k entries, gate closed throughout).
  Partial-commit catch-up needs a freshness-safe design (persist
  progress without opening the gate) and immediate re-poll
  scheduling; deferred as a pass-31 candidate rather than rushed.
- Each poll still clones and persists the whole reader state
  (~0.3 s at 20k history after the fixes above). Incremental
  state persistence is a format-level change; the current cost
  is operator-paced, not attacker-triggered.
- Alert delivery is sequential, so many pending reconciliation
  alerts against a dead webhook delay the poll (bounded per
  alert by `alertTimeoutMs`). Flooding pending alerts requires
  compromise-scale unmatched events, issuance is fail-closed
  meanwhile, and a per-poll alert budget would delay the alarms
  themselves.
- Shutdown does not await an in-flight poll: state persist is
  atomic and a re-fired alert after restart is a duplicate, which
  at-least-once allows; awaiting could hang shutdown behind many
  sequential RPC timeouts.
- RPC URL count is uncapped and two paths on one host count as
  two providers: operator configuration, exact-duplicate
  normalization already refuses the accidental case, and any cap
  would be an arbitrary policy number.
- The seed file could grow between `fstat` size check and read;
  writing to it requires the owner's write access to a 0600
  file, i.e. already controlling the seed.

## Tests

4 new cases (3 reader_daemon, 1 permit_service_main).
Off-chain suite 181/181 PASS (was 177); `node --check` on the
changed modules and `web/app.mjs`; local anvil smoke passed
unchanged. No contract code changed, forge results stand
(113/113).

## Not done

Hosting choice (VPS/domain, proxy rate limits + security
headers, snapshot target) and the production key ceremony
remain CC decisions; no process running anywhere, page not yet
live-wallet tested, no token issued, no money spent, nothing
deployed to mainnet, nothing synced to GitHub this round
(pass 29 + 30 await sync).
