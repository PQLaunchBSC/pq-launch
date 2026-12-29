# Security review pass 11 — reader daemon reorg/checkpoint + launched-token index decoding (2026-12-29)

Scope: `tools/reader_daemon.mjs`, `tools/consumed_nonce_reader.mjs`,
`tools/launched_token_index.mjs`. No contract code changed. Every
finding below was reproduced against the pre-fix code before fixing.

## Findings fixed

1. **Multi-provider agreement covered only the finalized head hash.**
   Logs and `name()`/`symbol()` metadata were read from the first
   provider alone, so a compromised or buggy primary that agreed on
   the head hash could omit a launch (defeating the copycat name
   screen) or invent a consumption (burning a nonce in signer
   policy) while a second provider sat unused. Fix: `eth_getLogs`
   results and metadata `eth_call` returns are fetched from every
   provider and must agree byte-for-byte (canonicalized) over the
   range every provider actually scanned; disagreement pauses
   issuance immediately and alerts (`provider_log_disagreement` /
   `provider_metadata_disagreement`). A single provider remains a
   recorded trust assumption.

2. **Logs outside the requested range, or carrying a fabricated
   block hash, were accepted.** The decoder validated shape, not
   placement: a provider returning a `PermitConsumed` log from
   before `startBlock` with an invented `blockHash` entered the
   consumed set. Fix: every decoded event must lie inside the
   requested range and its `blockHash` must equal the canonical
   hash for that block (cached per poll; the finalized block uses
   the cross-provider agreed hash). The halving overlap
   (`scannedTo < block <= toBlock`) is still skipped and re-fetched,
   and placement is checked when it is.

3. **Reader state file validation was shallow.** Only the consumed
   key's presence/uniqueness and checkpoint shape were checked: a
   `consumedKey` that disagreed with its own event fields was served
   as-is, foreign-namespace launched events entered the index,
   metadata could name unlaunched tokens, checkpoints could be
   non-monotonic or uppercase-hashed (permanent reorg walk-back),
   and an event above the latest checkpoint — impossible from the
   atomic writer — wedged every poll after restart with
   `duplicate_event`. Fix: strict field-by-field validation on load
   (exact key sets, lowercase address/hash formats, decimal fields,
   `consumedKey` recomputed and compared, namespace match on every
   event, checkpoints strictly increasing from `startBlock`, every
   event covered by a checkpoint, metadata exactly the launched
   set, unique alert keys). State format bumped to v2, which also
   records `startBlock`: restarting against old state with a
   different `startBlock` previously either left a never-rescanned
   history gap (lower) or kept stale events (higher); it now
   refuses and the operator resets the file deliberately. A v1
   file refuses to open and is rescanned from `startBlock` — safe
   pre-mainnet, nothing is hosted yet.

4. **Reconciliation trusted supplied identifiers.**
   `reconcileConsumedEvents` used `event.consumedKey` when present,
   so the same `(launcher, nonce)` twice with different supplied
   keys produced no duplicate-consumption alarm and a two-entry
   consumed set. It now recomputes the key from validated fields
   and rejects a supplied key that disagrees.
   `reconcileLaunchedEvents` had no duplicate detection at all: two
   `Launched` events for the same `(creator, nonce)` with different
   tokens/params (impossible on chain — one nonce launches once)
   matched the same log entry twice; the second now alerts as
   `duplicate_launch`. Both reconcilers validate creator/launcher,
   nonce, and params-hash formats instead of throwing raw
   `TypeError`s on malformed events.

5. **Token metadata was unbounded.** `decodeAbiString` accepted a
   1 MB `name()` return, which would be persisted in reader state
   and served in the public listing; issuance policy caps names at
   64 chars and symbols at 16. Fix: byte cap in `decodeAbiString`
   (default 1024, symbol read with 256) checked before allocation,
   plus character caps in `buildLaunchedIndex` (name 256, symbol
   64 — generous headroom over policy, still bounded). The index
   builder also validates nonce/block/logIndex decimal formats and
   the transaction hash instead of throwing raw `BigInt` errors or
   passing a malformed hash through to the listing.

6. **Freshness gate stayed open if the clock moved backwards.** A
   scan timestamp in the future made the scan age negative, so the
   staleness bound would not trip until wall clock caught up plus
   the bound. `evaluateFreshness` now reports a future scan
   timestamp as not fresh. (`decodePermitConsumedLog` also accepted
   a negative `BigInt` block number; `toBigInt` now rejects it,
   matching the launched-index decoder.)

## Assessed, no change

- **Single-provider omission.** With one RPC, an endpoint that
  silently drops logs still cannot be detected from inside; that is
  the documented trust assumption, and production wiring should
  configure two independent providers (now that agreement covers
  logs/metadata, the second provider actually buys detection).
- **Checkpoint history density.** One checkpoint per poll, last
  128: a deep reorg walks back to the newest surviving checkpoint
  and rescans; correctness holds, only rescan length varies.
- **`rangeSize` never recovers after halving.** A provider that
  once rejects a large range keeps the daemon on small ranges
  until restart. Performance only; the scan still completes within
  the poll.
- **Ancestry proof.** Event block hashes are checked against the
  primary's canonical hash and, with multiple providers, log sets
  (including block hashes) must agree across providers anchored at
  the agreed finalized head. Full parent-hash chain verification
  back from the finalized head was not added; the residual is a
  provider set that is consistently wrong together, which is the
  same trust boundary as head-hash agreement.

## Tests

6 new cases (out-of-range/wrong-hash rejection, cross-provider log
and metadata disagreement, state-file validation incl. tampered
key / event above checkpoint / `startBlock` mismatch / v1 refusal,
oversized metadata, metadata byte cap + index field validation +
duplicate launch, consumed-key recomputation + future-scan
freshness). Off-chain suite 102/102 PASS (was 96). No contract code
changed.
