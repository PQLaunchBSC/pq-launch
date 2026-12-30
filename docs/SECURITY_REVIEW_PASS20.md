# Security review pass 20 — finalized-head progression freshness + permit expiry margin

Scope: `tools/consumed_nonce_reader.mjs` (freshness gate),
`tools/reader_daemon.mjs` (finalized header), `tools/frontend_core.mjs`
+ `web/app.mjs` (launch flow), `docs/CONSUMED_NONCE_READER.md`,
`docs/PERMIT_ISSUANCE.md`. Date: 2026-12-30. No contract code
changed. Findings 1–2 were reproduced against the pre-fix code
before fixing.

## Findings fixed

1. **Freshness gated on scan age, not finalized-block age.**
   `docs/CONSUMED_NONCE_READER.md` specifies pausing when "the
   newest scanned finalized block is older than a staleness bound",
   but `evaluateFreshness` only checked when the last scan ran.
   Providers stuck serving an old head (or a halted chain) answer
   every poll successfully, so each poll refreshed the scan
   timestamp and issuance stayed open indefinitely against
   consumed/name-screening state frozen at the stuck head
   (reproduced: finalized block 1h old, repoll after +2h, still
   `fresh.ok === true` and `getConsumed()` served). The gate now
   requires both clocks fresh: recent scan AND finalized block
   timestamp within the bound (missing timestamp fails closed;
   far-future timestamp fails closed past a 60s skew allowance for
   clock drift). The bound must exceed the confirmation lag
   (confirmations × block time + poll interval) or the gate never
   opens — documented at the parameter.
2. **The finalized timestamp was never read, let alone agreed.**
   `blockHash` discarded everything but the hash. The daemon now
   fetches the finalized header per provider (`blockHeader`,
   strict quantity parse, range-checked) and requires hash AND
   timestamp agreement: one block has one timestamp, so
   same-hash/different-timestamp means a provider is inventing the
   field the age gate trusts — same `provider_disagreement` pause
   + alert, now carrying both timestamp lists. The slowest
   provider already bounded the finalized head (min candidate);
   with the age gate that now means a lagging provider pauses
   issuance instead of being silently outvoted. `status()` exposes
   `finalizedBlock` + `finalizedBlockTimestampMs` so an operator
   can tell chain-halted from provider-lagging.
3. **Frontend raced permit expiry.** `decodePermitIssueResponse`
   accepted any expiry > now, and the cached-permit path reused
   anything unexpired: a permit with seconds left (misconfigured
   API, clock skew, cached permit at end of life) would go through
   simulation + wallet approval and could expire before mining,
   reverting at the user's gas cost. Both paths now require a
   10-minute margin (`PERMIT_MIN_REMAINING_SECONDS`); the cached
   case says plainly to wait for expiry instead of applying fresh
   into a 409. The API issues 24h permits, so this only trips on
   misconfiguration/skew/end-of-life.

## Assessed, no change

- **Poll failure after a fresh scan** still leaves the gate open
  until the bound ages out (scan or block age, whichever trips
  first). That is the bound's purpose; immediate pause already
  applies to disagreement/chain-mismatch/reorg paths.
- **Single-provider timestamp trust.** With one provider, a lying
  timestamp is undetectable in principle — the recorded
  single-provider trust assumption, unchanged. Two providers now
  cross-check it.
- **Duplicate launch submission after a sent tx** (double-click is
  serialized; a second deliberate click after `tx sent` reuses the
  cached permit and would revert on chain at gas cost). Clearing
  the cache on send would strand the user behind a 409 if the tx
  is dropped; left as-is pending live-wallet testing.
- Name-reservation grace interplay (pass 19 residual) is closed
  by finding 1 in the stuck-head case: issuance now pauses while
  the finalized head is stale, so reservations cannot lapse
  against a frozen index while new permits keep flowing.

## Tests

4 new cases (pure freshness block-age/missing/future, daemon stuck
head pause+resume, same-hash/different-timestamp disagreement,
malformed timestamp) plus a permit-margin assertion and fixture
updates (fake chain serves timestamps; freshness fixtures carry
`finalizedBlockTimestampMs`). Off-chain suite **140/140 PASS**
(was 136); `node --check web/app.mjs`; local anvil smoke passed
unchanged (consumePermit ok, replay reverts `NonceAlreadyUsed`).
No contract code changed, forge results stand (112/112).
