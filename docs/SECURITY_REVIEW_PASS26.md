# Security review pass 26 — HTTP/API residuals + issuance-log store

Scope: `tools/permit_http_server.mjs`, `tools/permit_api.mjs`,
`tools/issuance_log_store.mjs` (plus bounded accessors on
`IssuanceLog` in `tools/permit_signer.mjs`, which the fixes need).
Date: 2026-12-31. No contract code changed. Every finding was
reproduced before fixing.

## 1. Log file rotated/truncated/foreign-appended between issuances forked the durable history silently

`persist()` appended blindly to whatever was at the log path. If
the file was rotated away (logrotate), truncated, or appended to by
a second writer between issuances, the next signature was still
released — onto a fresh file holding only seq N, or after a foreign
line (both reproduced: 201, `persistedSeq` advanced, damage visible
only when a restart refused the broken chain). That breaks the
write-before-release guarantee the public log exists for.

The store now tracks the file identity (dev+inode) and expected
size from open, and every append first proves the file is still
that file at exactly that size; anything else withholds the
signature (503). The check runs before opening `'a'` when a file is
tracked, so a rotated-away path is not recreated as an empty file a
restart would open as an empty log. The idempotent re-persist path
proves intactness too, instead of reporting "durable" for a file no
longer at the path. A failed rollback after a partial write poisons
the expected size, so later appends refuse until a restart
re-verifies via torn-tail recovery.

Related startup gap: a log path in a missing directory opened fine,
reported health ok, and 503'd every issuance forever (reproduced).
`openIssuanceLog` now refuses a missing/non-directory parent at
open.

## 2. Paged log/health still paid O(log size) per unauthenticated request

Pagination (pass 18) and the health cache (pass 9) bounded the
*response* and the *re-verify*, but `log.entries` copies the whole
log, and the API used it for the page slice, the count, and the
health tip. Worse, health re-hashed the entire chain after every
issuance: at a 20k-entry log, one `GET /health` after growth cost
~8 s of event-loop-blocking keccak (measured), re-triggerable by
alternating POST + health; a 1-entry log page cost ~6 ms of pure
copying.

`IssuanceLog` gained bounded accessors (`length`, `entryAt`,
`entriesRange` — copies of at most the slice asked for), the API
uses them everywhere, and health now verifies only the appended
segment chained onto the cached tip (after proving the cached
prefix tip is still in place; shrink or prefix change falls back to
full verify, a broken prefix stays broken). The production wiring
seeds the cache via `logVerifiedAtOpen`, since the store already
verified the full chain at open — the first health call no longer
re-hashes it. The pending-name reservation scan likewise copied and
walked the whole log per POST; it now answers from an incremental
name-pair index (each entry indexed once, slim fields only).

## 3. Service wiring swallowed explicit null/zero config into silent defaults

`createPermitService` spread optional config by truthiness, so
`policy: null`, `screening: null`, `nowSeconds: null`,
`authorityPk/Hash: null`, `nowSeconds: 0`, `policy: 0` were all
accepted and silently replaced with defaults (reproduced) —
bypassing the API's own startup validation, so a mistyped wiring
served with a different policy/clock/screen than the operator
wrote. Explicit nulls now throw, and the spreads key on
`!== undefined` so falsy-but-present values reach the API's
validators and fail there.

## 4. GET /tokens threw out of handle() on non-string fields

The address/hash checks used `RegExp.test`, which coerces: an index
entry whose `token` was an object with a crafted `toString` passed
validation and then threw `TypeError` at `.toLowerCase()`
(reproduced) instead of getting the malformed-index 503 every other
bad shape gets. Fields are now typeof-checked before the regex;
nonce/blockNumber accept string or safe integer, nothing else.

## Assessed, no change

- A hung async `getConsumed`/`getLaunched`/`persistLogEntry` wedges
  the issuance queue (the pass-25 alert shape). No timeout is added:
  releasing the queue slot while issuance is still in flight would
  break persist serialization, and responding 503 while keeping the
  slot does not unwedge anything. Production wiring passes sync
  daemon getters and the sync store, so the hang requires a
  misbehaving embedder; provider timeouts belong at the provider.
- POST /permits is still O(history) inside `issuePermit` (signer
  core) plus O(consumed + launched) provider validation. Queue-
  serialized and screen-gated; indexing the signer history is a
  larger refactor than this pass, noted for a later one.
- Same-size in-place rewrite of the log file is not caught by the
  identity/size check; chain verification at next open remains the
  backstop, and the path is operator-controlled. Deleting the file
  and restarting is indistinguishable from first run — the
  published snapshot/head anchor is the detection channel. Two
  processes sharing one log file: the second append by either now
  refuses, but each process's first interleaved append can still
  release before the size divergence is seen; single-instance
  remains an operator duty.
- Standalone API use (no `logVerifiedAtOpen`) still pays one full
  chain verify on the first health call; once per process, and the
  embedder chose not to assert a verified open.
- `GET /authority-pk` serves the 38 KiB blob under `no-store` per
  request; it is public, hash-pinned data and the proxy may cache
  it — origin bandwidth is a hosting choice, not a correctness gap.

## Tests

4 new cases (rotation/truncation/foreign-append withholding +
missing-directory open refusal; incremental health segment verify;
`/tokens` non-string fields; service null/zero config refusal).
Off-chain suite **159/159 PASS** (was 155); `node --check
web/app.mjs`; local anvil smoke passed unchanged. No contract code
changed, forge results stand (113/113 at pass 22).
