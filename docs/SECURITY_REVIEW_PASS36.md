# Security review pass 36 — issuance-log store, consumed/launched cores

Scope: `tools/issuance_log_store.mjs`, `tools/consumed_nonce_reader.mjs`,
`tools/launched_token_index.mjs`. Date: 2027-01-01.
No contract code changed. Every finding was reproduced before
fixing, except the directory-sync snapshot ordering (§2), which was
found by inspection — a directory fsync failure is not injectable
through the fs API in tests, and the fix is conservative.

## 1. Log path was not stat-gated; snapshot could overwrite the log

- A FIFO log path blocked startup forever in `readFileSync`, a
  directory threw a raw `EISDIR`, and a character device
  (`/dev/null`) read as an empty log whose appends then vanished
  while `persist` reported durable — signatures released with no
  log line at all (all reproduced). The reader state file got
  this gate in pass 28; the issuance log did not. Only a regular
  file opens now; non-string/empty paths refuse clearly.
- `publishSnapshot(logPath)` replaced the JSONL history with the
  snapshot JSON and the next open refused the broken chain
  (reproduced). Service-main config checks guard the env paths
  (pass 25), but the store primitive did not. Publishing over
  the log — directly, through a symlinked-directory alias, or
  with the log living at the snapshot's `.tmp` sibling (unlinked
  before the rename) — now refuses.

## 2. Snapshot published the directory-sync-pending entry

While `dirSyncPending`, the last entry's bytes are fsynced but
the file name may not be durable. `publicSnapshot` included it,
so a crash could lose the log file while a snapshot in another
directory survived showing the entry, and the restart would reuse
its seq against that published history. The pending entry now
joins the snapshot only once the directory sync lands.

## 3. Duplicate issuance-log entries reconciled last-wins

Both reconcilers built a `Map` by (namespace, launcher, nonce)
with plain `set`: a log containing two entries for one nonce —
impossible for an honest signer, whose nonce is max+1 — matched
an event against the later entry and reported `matched` with no
alarm (reproduced in both cores). A chain-valid log can still be
semantically impossible; duplicates now fail `invalid_log`
(fail-closed: the reader gate stays shut until the operator
looks).

## 4. Alerts took their type from the event

Alerts were `{ type, ...event }`: an event carrying its own
`type` overwrote the alarm classification (a compromise alarm
could read as `matched_ok`), and unknown fields of any size rode
into the alert handler/logs (reproduced). Alerts now carry only
the known event fields, normalized, type set by the reconciler;
optional placement identifiers are included only when
well-formed (the daemon's dedupe key still gets
transactionHash/logIndex from real events).

## 5. Launched-core duplicates and metadata overwrite

- `reconcileLaunchedEvents` checked duplicate (creator, nonce)
  only: the same token or params hash launched under two
  different (creator, nonce) pairs matched both log entries with
  no alarm (reproduced). Both now alarm `duplicate_launch`,
  mirroring `buildLaunchedIndex`. (One existing test fixture
  shared token + params hash between its stranger/mismatch
  events — on-chain impossible; the fixture now uses distinct
  values so the mismatch case stays covered.)
- `buildLaunchedIndex` metadata: case-variant duplicate keys
  (`0xab…` / `0xAB…`) silently overwrote, last wins deciding
  which name/symbol the screen checked. Duplicates now refuse.
  Two launches claiming one (blockNumber, logIndex) position —
  one log on chain — both entered the index; now
  `duplicate_launch`. Non-object metadata refuses as
  `invalid_params`.

## 6. Sparse shapes and freshness fail-open

- `evaluateFreshness` with `providerFinalizedHeads: [,]` read
  `ok: true` — `.map`/`.some` skip holes, so the gate opened
  with no provider head at all (reproduced). Index loop now.
- Sparse `topics` in both decoders crashed with a raw
  `TypeError` instead of the coded `decode_error` (`.map` skips
  holes); sparse/null events in both reconcilers likewise.
- `removed: 1` / `"true"` was accepted as a live event in both
  decoders; the JSON-RPC field is boolean, anything else present
  is now a decode error. Null options objects destructure to the
  coded `invalid_params` instead of a raw `TypeError`.

## Assessed, no change

- Snapshot skip after an operator `chmod 000` (pass 32 skip sees
  dev/ino/size unchanged): operator action on a public file;
  the 60-skip forced rewrite bounds it.
- A hardlinked snapshot target: rename replaces the alias
  directory entry, the log name keeps the inode — not
  destructive, unlike the same-path case fixed above.
- Whitespace-only log tail without newline: next append
  concatenates onto the whitespace line, which still parses;
  reopen verified.
- Duplicate launch split across catch-up chunks still classifies
  at the completing poll (pass 32 caveat, unchanged).

## Tests

3 new cases (one per module; the launched fixture noted in §5
updated). Off-chain suite **201/201 PASS** (was 198);
`node --check web/app.mjs`; local anvil smoke passed unchanged.
No contract code changed, forge results stand (113/113).
