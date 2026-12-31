# Security review pass 34 — HTTP/API residuals, name-screening residuals

Scope: `tools/permit_http_server.mjs`, `tools/permit_api.mjs`,
`tools/name_screening.mjs`. Date: 2026-12-31. No contract code
changed. Every finding was reproduced before fixing.

## 1. Screening homoglyph coverage had holes in whole blocks

Only half of lowercase Greek was folded, so `βitcoin`, `Biηance`,
`bitcσin`, and `binanςe` all passed; currency/math signs are
symbols (not letters) and were dropped entirely, the pass-27
₿/₮ failure class one block over: `€thereum` skeletoned to
`thereum`, `binan¢e` to `binane`, `∑thereum` to `thereum`, and
`µsdt` (micro sign → μ, unfolded) passed as a symbol. Emoji
letter blocks (negative-circled/squared, regional indicators)
were likewise dropped: `🅱inance` skeletoned to `inance`.

The fold table now completes lowercase Greek, adds the IPA twins
of folded Greek (ɛ/ʊ/ʋ for ε/υ/ν) and hooked/stroked Latin
variants, folds currency/math signs (€ ¢ £ ¥ ₽ ₹ ₦ ₱ ₵ ₸ ₺ ₭ ₲
₣ ₩ ₤ ∑ ∃ ∫ ∂ ∀), and folds the three emoji-letter ranges
(plain squared/circled already NFKD-fold).

## 2. Impersonation affixes did not compose

Only one affix was stripped from a reserved skeleton, so
`OfficialRealBTC`, `RealOfficialUSDT`, `BTCVerifiedOfficial`,
`TheRealBTC`, and `TheBTC` passed while `OfficialBTC` was
reserved. Affixes now strip repeatedly from either end (seen-set
bounded, so a crafted `realrealreal…` name cannot branch
exponentially), and `the` joins the affix list. Generic suffixes
(`coin`, `token`, `team`, a year) stay allowed for short
tickers, as decided in pass 19; long brands remain
containment-blocked regardless.

## 3. Operator extras were re-skeletoned on every POST

`screenTokenName` re-validated and re-skeletoned every
`extraReserved`/`extraBrands` entry on every call (twice: once to
validate, once to map). A 2,000-entry reserved list cost ~6 ms of
serialized issuance-queue time per unauthenticated POST in
reproduction. Skeletonized lists are now cached by frozen-array
identity (WeakMap, like the launched-pair cache); the API freezes
private copies at startup, which also stops later mutation of
the caller's array from silently changing what is screened.
200 screens against 2,000 extras: ~1,218 ms → ~1.3 ms. Mutable
arrays are still re-read every call. Same module: unknown
screening option keys (`extraReservedd`) silently screened with
no extras — now `invalid_screening_options`, fail closed.

## 4. `GET /tokens` lagged the pass-33 frontend decoder

The API still served zero token/creator/launchParamsHash/
transactionHash fields, padded or lone-surrogate names/symbols,
and duplicate token/paramsHash entries within a page, all with
200 — which the page decoder then rejected wholesale, turning a
malformed index into a silently broken listing instead of the
diagnosable 503 every other malformed shape gets (the pass-23
rule). The served-page validation now mirrors the decoder
exactly. Cross-page duplicates stay the frontend's check;
detecting them server-side would reintroduce the O(index) scan
pagination exists to remove.

## 5. Shape failures escaping or mislabelled in the API

- `handle(null)` threw a raw TypeError instead of a coded reply;
  it is a 404 now.
- A throwing `persistedLogSeq` escaped `handle()` from both
  `/health` and `/permits/log`. Health stays liveness (pass 32:
  reports `logEntries: 0` / `logValid: false`, no 503
  restart-loop); the log endpoint 503s rather than serving a
  history it cannot bound. Throwing getters on token-index
  entries likewise map to the malformed-index 503.
- A missing/non-string name or symbol fetched chain state and
  returned a 422 screening verdict (`empty_skeleton`) for a
  malformed request. Shape is checked before any provider or
  screening work and answers 400 `invalid_params`.
- The unknown-field echo truncated (pass 13) but did not
  neutralize: bidi/control characters in an attacker-chosen field
  name reordered the log line the message lands in. They are
  replaced, mirroring `formatApiError` (pass 33).
- A non-string page query (`{}`, `5`) was String()-coerced by
  `URLSearchParams` into a default page. Refused as
  `invalid_params`.

## 6. HTTP adapter: charset disagreement, duplicate-scan waste

- Content-Type parameters were ignored, so
  `application/json; charset=utf-16` was accepted and the body
  decoded as UTF-8 — the bytes screened/signed were not the text
  the caller declared. A non-UTF-8 charset is now 415; other
  parameters stay ignored.
- `hasDuplicateTopLevelKeys` built every skipped string value
  character by character and threw it away: a 1 MiB string value
  (the `maxBodyBytes` ceiling) cost ~65 ms of event-loop time in
  the scan alone, on top of `JSON.parse`. Skipped values are now
  scanned escape-aware without building, and no-escape keys slice
  directly (~6 ms for the same input).

## Assessed, no change

- `limit=0` clamping to 1 and leading-zero page parameters:
  documented/tested behavior, same numeric meaning to every
  reader; unknown query parameters stay ignored.
- OPTIONS preflight on any path, trailing-slash and
  absolute-form URLs 404ing, POST query strings ignored: no
  semantic disagreement with any other layer.
- Cherokee/Armenian lookalike alphabets and variation selectors:
  pass-27 assessment stands.
- Numeric suffixes on affix claims (`BTCOfficial2026`): not
  stripped — year-suffixed meme names are legitimate, and long
  brands are containment-blocked with or without digits.
- Direct `screenTokenName` on a megabyte input still skeletons
  it; the production path is bounded by the API pre-check
  (pass 33). Hung persist/provider wedging the issuance queue
  and slow-body bounds: pass-26/18 assessments stand.

## Tests

5 new cases (name_screening ×3, permit_api, permit_http_server).
Off-chain suite **195/195 PASS** (was 190); `node --check
web/app.mjs`; local anvil smoke passed unchanged. No contract
code changed, forge results stand (113/113).
