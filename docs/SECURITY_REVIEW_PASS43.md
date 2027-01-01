# Security review pass 43 — name_screening residuals, consumed/launched reader residuals

Scope: `tools/name_screening.mjs`, `tools/consumed_nonce_reader.mjs`,
`tools/launched_token_index.mjs` (+ their test files). Every finding
reproduced before fixing. No contract code changed.

## Name-screening findings fixed

1. **Letterlike / Cherokee / Arabic-digit lookalikes passed.**
   `©`/`®`/`℗`/`℮` are symbols, not letters, so they were dropped
   entirely ("©ake" skeletoned to "ake" and passed the reserved
   "cake" — the pass-27 ₿/₮ class). Cherokee letters that render
   as Latin capitals ("BᏏnance", "Ꮪake"), Lisu ꓐ, Armenian
   օ/ս/հ/մ, the remaining IPA twins (ʄ/ʛ/ɮ/ʅ/ʆ/ʇ/ʑ/ʓ), Greek
   ϳ/ϼ, and Cyrillic ԛ/ԝ likewise survived unfolded. Arabic-Indic
   and Extended Arabic-Indic digits are numbers, so they were kept
   but never leet-folded ("B١nance", "٨itcoin" passed). All fold
   now (Cherokee keys are the lowercase forms `toLowerCase`
   produces).
2. **"Never throws" broken by getters/Proxies.** A throwing
   `launched` getter, a Proxy options object, a launched entry
   with a throwing `name` getter, or a frozen extras array with a
   throwing element getter escaped `screenTokenName` as a raw
   exception (a 500 in the API layer, not a screening verdict; cf.
   pass 41/42 getter guards). Options enumeration/destructuring,
   extras skeletonization, and launched-pair building are guarded
   and fail closed with the existing reason codes.
3. **Launched-pair cache went stale on mutable entries.** Only the
   array's frozenness was checked before caching skeletons, so a
   frozen array of mutable entries kept comparing duplicates
   against the pre-edit pair after an in-place edit. The cache now
   requires every entry frozen too (the reader's index shape); a
   frozen array of mutable entries is re-read every call.

## Reader findings fixed

4. **Freshness gate opened on the zero finalized head.**
   `evaluateFreshness` shape-checked provider heads but accepted
   the zero hash, so providers agreeing on zero — no real
   finalized block has that hash (pass-40 zero-hash class) — read
   as agreement. Zero heads are malformed now. Negative epoch-ms
   scan/block timestamps also read as fresh against a near-zero
   `nowMs` (broken clock); they fail closed.
5. **Reconcile accepted zero shapes the decoders reject.**
   `reconcileConsumedEvents` accepted expiry `0` and a zero params
   hash into the consumed set/alert; `reconcileLaunchedEvents`
   accepted a zero params hash. Both decoders refuse these
   (pass 40); the reconcilers now refuse them too, so a hand-fed
   or persisted event cannot reintroduce them.
6. **Alert placement identifiers were width-checked only.** A
   20-digit `blockNumber`/`logIndex` above uint64 and zero
   block/transaction hashes rode into both reconcilers' alerts —
   shapes the decoders and the state loader refuse. Optional
   identifiers are included only when value-well-formed.
7. **Malformed trusted-prefix log entries threw raw.** With a
   verified log prefix, entries are not re-verified, so a prefix
   entry mutated after verification (or hand-fed) escaped as
   `consumedKey`'s raw `PermitRequestError` (consumed) or a raw
   `TypeError` at `e.permitAddress.toLowerCase()` (launched)
   instead of `invalid_log`. Entry shape is checked before use in
   both reconcilers, prefix or not.
8. **Foreign-chain-stamped launch could match and suppress the
   alarm.** `reconcileLaunchedEvents` ignored `event.chainId`, so
   an event stamped with another chain but identical
   creator/nonce/params matched this deployment's log entry and
   counted as matched. Foreign-stamped events never match now
   (they alert as unmatched, preserving the wrong-namespace
   verdict).
9. **`decodeAbiString` field label threw raw.** A non-string
   `field` (Symbol, throwing `toString`) escaped as a raw
   `TypeError` from the message templates instead of the coded
   `decode_error`. The label is sanitized to a string first.

## Assessed, no change

- `buildLaunchedIndex` accepts metadata with control/bidi
  characters, padded names, or an empty skeleton: the name is real
  chain metadata, its skeleton still feeds duplicate detection,
  and the API already 503s only the listing page containing it
  (pass 18/34) instead of halting the whole index and issuance
  gate for one bad token. The builder also has no namespace
  parameter by design; the daemon supplies one deployment's
  events and the state loader pins chain/launchpad.
- Throwing getters in the reader decoders/reconcilers' options:
  unlike `screenTokenName`, these take plain objects parsed from
  JSON-RPC/state by the daemon, and their coded-error contract
  covers malformed shapes, not in-process hostile objects.
- Fractional-millisecond freshness timestamps: harmless, ages
  compare correctly.
- Digits 2/6/9 stay unfolded (no settled leet reading), and
  further scripts (full Cherokee/Lisu/Armenian alphabets) stay
  unfolded beyond the clear Latin lookalikes above; screening is
  a floor, not a guarantee.

## Tests

3 new off-chain cases (one per module); one pass-19 fixture entry
frozen to match the cache condition. Forge 116/116 PASS
(unchanged); off-chain 227 pass + 1 skipped / 228 (was 224 + 1 /
225); `node --check web/app.mjs`; local anvil smoke passed.
