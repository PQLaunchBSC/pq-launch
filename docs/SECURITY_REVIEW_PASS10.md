# Security review pass 10 — issuance log store / snapshot + name screening (2026-12-29)

Scope: `tools/issuance_log_store.mjs` (durable log + public snapshot),
`verifyIssuanceLog` in `tools/permit_signer.mjs`, the public-log read
path in `tools/permit_api.mjs`, and `tools/name_screening.mjs`. No
contract code changed. Every bypass below was reproduced before fixing.

## Findings fixed

1. **Unpersisted log entries were published.** `publicSnapshot()` and
   `GET /permits/log` served the whole in-memory log, including an
   entry whose persist had failed (signature withheld, nonce burned
   in-process). A restart drops that entry and reuses its seq for a
   different entry, so any mirror that fetched it would see the public
   history fork — undermining the log's purpose. Fix: snapshots and
   the log endpoint serve only the durably persisted prefix
   (`persistedSeq`); `createPermitApi` now requires a
   `persistedLogSeq()` injection whenever `persistLogEntry` is wired,
   and the production wiring supplies it. `/health`'s `logEntries`
   reports the same published count.

2. **Snapshot verification threw on malformed mirrors and accepted
   unauthenticated extra fields.** `verifyPublicSnapshot` dereferenced
   `entryHash` on a possibly-null last entry, and `verifyIssuanceLog`
   threw on null entries; an entry carrying extra fields (e.g. a fake
   `signature`) verified fine because the entry hash ignores them.
   Fix: strict entry shape in `verifyIssuanceLog` — exact key set and
   per-field formats (lowercase addresses/hashes, decimal nonce,
   integer timestamps). This also closes the `|`-join boundary-shift
   class: no field can contain the separator. Verification never
   throws now; malformed input returns `{ ok: false }`.

3. **Partial writes could release a signature without a durable log
   entry.** `persist()` called `writeSync` once and ignored its return
   value; a short write would fsync a torn line and still count as
   persisted, and the torn tail would be truncated at next open —
   a released signature with no log entry. Fix: write loop until the
   full line is on disk, throw on a zero-progress write. The torn-tail
   truncation at open also fsyncs the file itself now, not only the
   directory.

4. **Name screening bypasses (all reproduced live):**
   - Cyrillic/Greek homoglyphs: "Binаnce" (Cyrillic а) skeletoned to
     `binnce` and passed. Skeleton now folds a Cyrillic/Greek/Latin
     homoglyph table, plus `8->b` and `!`/`|` between letters -> `i`
     ("B!nance", "8itcoin" also passed before).
   - "Bitcoin Official" / "Ethereum Official" passed: only the exact
     names were reserved. `bitcoin`, `ethereum`, `usdcoin` joined the
     protected-brand containment list.
   - Brand containment checked the name only, so symbol
     `BINANCEOFFICIAL` passed with an innocent name. Brand skeletons
     are >= 6 chars, so containment now applies to the symbol too
     (`protected_brand_in_symbol`).
   - Visual digraphs: "Quanturn Cat" dodged the duplicate-pair check
     against "Quantum Cat"; `rn->m` / `vv->w` now fold on both sides.
   - Reverse bug: a purely Chinese name skeletoned to empty and was
     rejected as `empty_skeleton`. Non-Latin letters now survive the
     skeleton, so Chinese names pass screening and duplicate detection
     works on them.

## Assessed, no change

- **Two processes opening the same log file** would interleave
  appends and diverge. Production wiring is a single process
  (`createPermitService`); a lockfile with stale-lock recovery is a
  hosting-time decision, noted here rather than half-built.
- **Complete-JSON-but-unterminated tail** at open is kept (chain
  verification decides). If the crash hit before fsync, the signature
  was never released and keeping the entry only burns a nonce/rate
  slot — fail-closed, as before.
- Snapshot trust anchor remains the published `headHash`; internal
  chain consistency alone cannot authenticate a mirror, by design.

## Verification

2 new off-chain cases (homoglyph/leet/digraph/CJK screening;
malformed-mirror snapshot rejection incl. extra fields) plus
unpersisted-entry publication assertions in the persist-failure case.
Off-chain suite 96/96 PASS (was 94); `node --check` on web modules;
forge re-run 112/112 PASS (no contract change).
