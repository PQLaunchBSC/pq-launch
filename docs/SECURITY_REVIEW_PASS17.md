# Security review pass 17 — reader state-file handling + signer/API residuals

Scope: `tools/reader_daemon.mjs` (wiring validation, state load/persist),
`tools/permit_signer.mjs` (`IssuanceLog.append`, entry shape),
`tools/permit_request.mjs` + `tools/permit_api.mjs` (policy validation).
Date: 2026-12-30. No contract code changed. Every finding below was
reproduced against the pre-fix code before fixing.

## Findings fixed

1. **Reader persist followed a planted symlink at the predictable tmp
   path.** `persistState` did `writeFileSync(statePath + '.tmp')`, so a
   pre-planted symlink there redirected the state JSON onto its target,
   overwriting that file (reproduced: victim file replaced by state).
   Fix: unlink whatever sits at the tmp path, then create exclusively
   (`wx`, mode `0o600`), write + fsync through the fd, rename as before.
2. **Reader wiring accepted a zero permit/launchpad address and
   permit == launchpad.** Such a daemon polls happily forever and
   serves an empty consumed set / screening index as fresh — issuance
   would run blind behind a green freshness gate. Zero addresses are
   rejected in `normalizeAddress`; duplicate addresses refuse startup
   (cf. factory config collisions, pass 6).
3. **`startBlock` coercion traps:** `BigInt(true) === 1n` silently
   scanned from block 1; `1.5` threw a bare `RangeError`. Only bigint /
   safe-integer / canonical decimal string are accepted now.
4. **Timer overflow:** `rpcTimeoutMs`/`stalenessBoundMs` past 2^31-1 ms
   make `setTimeout` fire at ~1 ms (every RPC "times out"); `start(0)`
   clamped to a 1 ms poll interval hammering every provider. All three
   are range-checked (`start` requires >= 1000 ms; finality is 15
   confirmations, faster polling buys nothing). Non-function
   `onAlert`/`onError` and non-string `statePath` also refuse startup
   instead of failing obscurely per poll.
5. **State loader did not enforce writer invariants.** A state file
   with 5,000 checkpoints (writer keeps 128) loaded fine — and a reorg
   walk-back would fire one `eth_getBlockByNumber` per stored
   checkpoint. Alert keys were unbounded (100k-char key accepted),
   nonce/expiry/block/logIndex decimal strings unbounded (BigInt on a
   megabyte of digits is a startup CPU sink), metadata name/symbol
   length unchecked before `buildLaunchedIndex` spreads them. Loader
   now caps: checkpoints <= 128, alert keys <= 1024 chars, uint256
   fields <= 78 digits, block/logIndex <= 20 digits, metadata within
   writer caps (512/128 UTF-16 units).
6. **`IssuanceLog.append` chained garbage.** It validated only the
   namespace: a string `issuedAt` carrying the `|` hash separator, junk
   hashes, nonce `'x'`, negative expiry all entered the chain, making
   the whole log unverifiable and bricking the store on next open; a
   numeric launcher crashed with a bare `TypeError`. Append now
   validates every field to the shape `verifyIssuanceLog` demands
   (canonical non-zero nonce, `expiry > issuedAt`, lower-case bytes32
   hashes, non-zero launcher) and refuses before chaining.
   `verifyIssuanceLog`'s entry shape tightened to match (nonce
   `/^[1-9][0-9]*$/`, `expiry > issuedAt`).
7. **Partial/garbage issuance policy silently disabled caps.**
   `createPermitApi({ policy: {} })` started fine: every comparison
   against an `undefined` bound is false, so name/supply/rate caps
   vanished, and a NaN TTL surfaced only as a per-request digest crash.
   New `validatePolicy` (permit_request.mjs) sanity-bounds every field
   (TTL/window <= 30d, supply within the curve's 1e30 cap, etc.) and
   runs at API startup and inside `issuePermit`.

## Assessed, no change

- `GET /tokens` serializes the whole launched index per request
  (unbounded as launches grow, unlike the paged public log). Proper
  fix is pagination plus a frontend change to page through it;
  truncating server-side alone would silently hide tokens from the
  listing. Deferred as a contract change, not a silent cap.
- Issuance-log store appends follow a symlink at the operator-chosen
  log path itself; that path is operator configuration (a symlinked
  log location can be intentional), unlike the derived tmp name in
  finding 1.
- Two reader processes sharing one state file: single-process
  production wiring remains the documented assumption.

## Tests

4 new cases (append validation, policy startup refusal, reader wiring
rejections, state bounds + tmp-symlink). Off-chain suite **126/126
PASS** (was 122); `node --check web/app.mjs`; local anvil smoke passed
unchanged. No contract code changed, forge results stand (112/112).
