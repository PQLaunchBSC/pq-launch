# Security review pass 27 — signer/request/name-screening residuals

Scope: `tools/permit_signer.mjs`, `tools/permit_request.mjs`,
`tools/name_screening.mjs` (plus the display-forbidden regex copies in
`tools/permit_api.mjs` / `tools/frontend_core.mjs`, kept in sync).
Date: 2026-12-31. No contract code changed. Every finding was
reproduced before fixing.

## 1. Signer history scan was O(log size) with two whole-log copies per issuance

Pass 26 deferred this ("POST still O(history) inside the signer
core"). `issuePermit` copied the entire log twice per issuance —
`log.entries.map(...)` for the rate-limit history and
`log.entries.filter(...)` for the nonce — ~34 ms against a 20k-entry
log in reproduction, growing with every launch ever, on the
serialized issuance queue.

`IssuanceLog` now maintains two indexes on append (rebuilt in
`fromJSONL` after chain verification): entries by launcher, and max
nonce per (chainId, permitAddress, launcher). `issuePermit` reads
only the requesting launcher's entries (`entriesForLauncher`) and
its namespace nonce maximum (`nextNonceFor`). Live-slot, daily-cap
(across namespaces), and rotation nonce-restart semantics are
unchanged and covered by a reload test. 20 issuances against the
same 20k log now take ~40 ms total.

## 2. Log nonce had no width cap

`append` and `verifyIssuanceLog` accepted a nonce of any length: a
100,000-digit nonce chained and verified fine, bloating the public
log and every later `BigInt` conversion. Nonces are uint256, so both
now cap at 78 digits and the uint256 maximum — the same width rule
passes 17/23 applied to the reader and frontend.

## 3. Exported digest helpers hashed unencodable inputs

`permitDigest` concatenated a short `paramsHash` (`0x11`) as a
1-byte word and returned a digest mirroring no `abi.encode` the
contract computes; negative/huge words threw raw
TypeError/SyntaxError or silently produced >32-byte words. Every
field is now validated to its on-chain shape (chainId, addresses,
32-byte paramsHash, nonce 1..uint256, positive expiry) and refused
with `invalid_params`. `wordUint`/`wordAddr` enforce the same for
`launchParamsHash`.

## 4. Partial policy and malformed history failed open in permit_request

`validateLaunchParams` / `checkIssuanceAllowed` never validated the
policy: a config typo (`maxNameLength: undefined`) compared every
cap against `undefined` (always false) and a 5,000-char name passed;
a NaN TTL returned `expiry: NaN`. Both now call `validatePolicy`
(pass 17) first. `checkIssuanceAllowed` also skipped records with a
non-string launcher (a mangled record for this launcher could hide a
live permit) and coerced string expiries; malformed records now
throw `invalid_history`. `nextNonce` threw raw
TypeError/SyntaxError/RangeError on malformed nonces and converted
100k-digit strings; canonical uint256 forms only now. Expiry
overflow near `MAX_SAFE_INTEGER` is refused in
`checkIssuanceAllowed`, before the signer is called — previously
`issuePermit` signed first and failed at log append. A non-Set
`consumed` argument is refused upfront instead of throwing
TypeError mid-issuance.

## 5. Invisible / bidi characters beyond the original override set

The forbidden-char set covered bidi overrides but not bidi isolates
(U+2066–2069), the Arabic letter mark (U+061C), line/paragraph
separators (U+2028/2029), soft hyphen, Hangul fillers, braille
blank, Khmer inherent vowels, or the combining grapheme joiner —
all allowed inside a token name, rendering as invisible/blank space
or reordering displayed text while skeletoning to a different token.
The set is widened in `permit_request.mjs` and kept in sync in the
API's `GET /tokens` shape check and the frontend token-list decoder,
so a hostile index entry carrying one is the diagnosable 503 /
rejected listing, not a rendered impersonation.

## 6. Name screening: crypto signs and IPA lookalikes; options could throw

Skeleton dropped the crypto signs entirely (they are symbols, not
letters): "₿itcoin" → `itcoin`, "USD₮" → `usd`, "ΞTH" kept a
non-Latin xi — all passed screening. IPA/hooked lookalikes likewise:
"Binɑnce", "PQLɑunch", "ƭether", "ϐinance" (beta symbol, folded
pre-NFKD like the pass-19 q). All now fold to their ASCII skeleton.
`screenTokenName` claimed never to throw, but null options and a
string `extraReserved` threw TypeError, and a non-string extra entry
skeletoned to `''` and was silently dropped (an operator's intended
reservation vanishing). Malformed options now return
`invalid_screening_options`, fail-closed.

## Assessed, no change

- Variation selectors / tag characters stay allowed: they are part
  of legitimate emoji presentation (❤️, subdivision flags) in meme
  names, and the skeleton strips them for duplicate detection.
- Cherokee / Armenian lookalike alphabets not folded: no reserved
  identity is reachable through a single obvious glyph the way
  ₿/Ξ/ɑ reach one, and folding whole scripts risks false duplicate
  collisions for names actually written in them. Revisit if a
  concrete impersonation shows up.
- `entriesForLauncher` returns copies; a launcher's own history is
  rate-limited (3/day), so the copy is bounded by their own usage.

## Tests

6 new cases (2 per module). Off-chain suite 165/165 PASS (was 159);
`node --check web/app.mjs`; local anvil smoke passed unchanged. No
contract code changed, forge results stand (113/113).
