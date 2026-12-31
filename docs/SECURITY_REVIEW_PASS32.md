# Security review pass 32 — reader reconcile-on-partial, snapshot publication residuals

Scope: `tools/reader_daemon.mjs` (the pass-31 deferred alarm-latency
trade-off), `tools/issuance_log_store.mjs` snapshot publication
(+ `docs/CONSUMED_NONCE_READER.md`, `docs/PERMIT_ISSUANCE.md`),
health path re-checked in `tools/permit_api.mjs` /
`tools/permit_service_main.mjs`. Date: 2026-12-31. No contract code
changed. Every finding was reproduced before fixing.

## 1. Compromise alarm waited for catch-up completion — and for a stalled catch-up, forever

Pass 31 deferred all reconciliation to the completing poll. An
unmatched consumption committed in the first catch-up chunk
therefore alarmed only when the whole backlog finished scanning;
reproduced with the provider dying after chunk 1: the event was
durably committed, yet no alarm fired and `status().pendingAlerts`
reported 0, indefinitely. The gate stayed closed throughout, so
issuance was safe — but the one signal that the authority key may
have signed outside the service was parked behind exactly the
provider outage that stalls catch-up.

Incremental reconciliation on partial commits, matching only the
events the chunk just scanned:

- Sound because the issuance log is a complete local record: an
  entry is appended before its signature is released, so a
  consumed/launched event with no matching entry now will still
  have none at completion — later chunks add events, never log
  entries for earlier ones. (This assumes `getLogEntries` is
  current, as the production wiring's live store view is; a
  lagging embedder view widens the false-alarm window the
  completing poll already had.)
- Bounded cost per chunk: log index build plus appended-segment
  chain verification. The verified-prefix tracking now spans
  partial and complete reconciliations (longest matching prefix
  wins), so neither the next chunk nor the completing poll
  re-hashes the whole log; chunks that scanned no new events skip
  reconciliation entirely.
- Same at-least-once/dedupe semantics: delivered early alarms
  record their key in the chunk's persisted `alertedKeys`, so a
  restart and the completing poll do not re-fire them;
  undelivered early alarms count in `pendingAlerts` and retry on
  every later chunk (alongside undelivered alerts from the last
  complete poll), and the completing poll re-derives them from
  the full set if the in-memory retry list was lost to a restart.
- A broken issuance-log chain throws on a partial chunk exactly
  as on a complete poll (fail closed; the chunk rescans after
  the operator fixes the log).

## 2. Snapshot publication rewrote the whole history every interval, at state-file permissions

- `publishSnapshot` unconditionally rewrote and fsynced the
  entire snapshot on every call (reproduced: unchanged republish
  replaced the inode), so the periodic publisher paid O(log size)
  event-loop-blocking work per interval forever and churned the
  file for any syncing mirror. An unchanged snapshot (same
  path/count/head) is now skipped while the exact file the store
  wrote (dev+inode+size) is still in place; a deleted or replaced
  snapshot republishes, keeping the self-healing property, and
  the shutdown final publish still writes whenever issuance moved
  the head since the last publish.
- A same-size in-place edit of the same inode is the one change
  the skip cannot see, so a real rewrite is forced after 60 skips
  (about hourly at the default 60 s interval) to bound how long
  such an edit can stand; mirror-side chain verification catches
  it regardless.
- The temp file was created `0o600`, copied from the reader
  state-file pattern — but the snapshot is the public log, also
  served unauthenticated over HTTP, so a static mirror running as
  another user could not read it while startup reported success.
  Now `0o644` subject to umask (an operator who wants it private
  keeps a restrictive umask or directory).
- A failed rename (e.g. target is a directory) left the temp
  snapshot behind; write failures already cleaned up, rename
  failures now do too.

## Assessed, no change

- Events committed by a previous process are not early-reconciled
  after a restart (no persisted reconciled-through marker; adding
  one is a state-format change) — the completing poll covers
  them, as before. A duplicate consumption/launch split across
  chunks is classified `duplicate_*` only by the completing poll
  (the second event may early-alarm as unmatched first); an
  early-alarmed event later reorged out stays alarmed, the
  existing append-only alarm rule.
- Health stays liveness: `ok: true` / 200 while the reader is
  catching up or stale, and while `logValid` is false. Flipping
  the status would restart-loop a correctly fail-closed service
  during catch-up or a provider outage; readiness is already
  signalled by `POST /permits` 503 and the `logValid` field.
  Health exposes only public namespace data — no reader error
  text or pending-alarm detail that would tell an attacker an
  alarm is undelivered. `logValid` verifies the in-memory log
  (including an unpersisted entry) while `logEntries` counts the
  persisted prefix; the verdict is over a superset and the
  public log/snapshot still publish only the persisted prefix.
- Periodic snapshot-publish failure after startup stays log-only
  (passes 25/30): the initial publish must succeed or startup
  refuses, a transient failure must not kill a running service,
  and the skip check self-heals a deleted/replaced snapshot on
  the next interval. Snapshot-staleness alerting belongs with
  the hosting/monitoring choice, still CC's.
- Snapshot freshness still is not proven by verification (old
  prefix snapshots verify forever); mirrors must compare
  count/headHash against the latest anchor and refuse rollback,
  unchanged since pass 19. `GET /authority-pk` serving ~38 KB
  unauthenticated is the public key by design; per-IP rate
  limits remain the reverse proxy's job.

## Tests

2 new cases (reader early alarm under stalled catch-up +
undelivered retry per chunk; snapshot skip/self-heal/forced
rewrite/mode/temp cleanup), and the pass-31 catch-up test updated
for the early alarm. Off-chain suite 186/186 PASS (was 184);
`node --check` on changed modules and `web/app.mjs`; local anvil
smoke passed unchanged. No contract code changed, forge results
stand (113/113).

## Not done

Hosting choice (VPS/domain, proxy rate limits + security
headers, snapshot target) and the production key ceremony remain
CC decisions; no process running anywhere, page not yet
live-wallet tested, no token issued, no money spent, nothing
deployed to mainnet, nothing synced to GitHub this round
(pass 29 + 30 + 31 + 32 await sync; PLAN.md's mainnet platform
address still uncommitted locally).
