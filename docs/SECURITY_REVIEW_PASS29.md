# Security review pass 29 — app residuals, HTTP/API residuals

Scope: `web/app.mjs`, `tools/permit_http_server.mjs`,
`tools/permit_api.mjs` (plus the adjacent `getConsumed` getter in
`tools/reader_daemon.mjs` and pure helpers in
`tools/frontend_core.mjs`). Date: 2026-12-31. No contract code
changed. Every finding was reproduced before fixing.

## 1. Permit refusals rendered as "[object Object]"

The API error shape is `{ error: { code, message, reasons? } }`,
but the page interpolated `json.error` directly, so every launch
refusal read `permit refused: [object Object]` — the machine code
(`live_permit_exists`, `rate_limited`, screening reasons) never
reached the user, who could not tell "wait for expiry" from
"rename the token". New `formatApiError` in `frontend_core`
shape-checks code/reasons and bounds the message (the body is
untrusted input rendered into the DOM), returning null for any
other shape so callers fall back to the HTTP status. Used by the
launch, authority-pk, and token-list error paths.

## 2. POST /permits paid O(consumed) validation per request

The pass-19 provider-format check regexed every consumed key on
every POST (~8 ms of serialized queue time per request against a
20k-key set in reproduction; 20 POSTs against 20k keys took
230 ms), and the reader rebuilt the consumed Set (map + copy)
on every `getConsumed()` call (~4.4 ms at 20k). Unauthenticated
work growing with launches, inside the issuance queue — the
amplifier class passes 18/26 removed from the log/health paths.

- Reader: the consumed snapshot is cached by state identity like
  the launched index and served as a read-only Set subclass
  (add/delete/clear throw; `Object.freeze` alone does not stop
  Set mutation). Sharing one instance is safe only because no
  caller can delete a key and free a live permit slot.
- API: validated consumed keys are memoized by string (strings
  are immutable; malformed keys are never memoized and still
  fail closed every request), and whole-collection verdicts for
  frozen provider output are cached by identity+size, so the
  production path does not even iterate. Mutable provider output
  is never identity-cached: a same-size in-place swap is
  revalidated and still 503s. A frozen collection must not be
  mutated in place (the reader's cannot be).

## 3. Sparse launched index slipped past validation

`.every` skips holes, so a sparse launched index passed POST
validation and only failed inside screening as a 422, while
`GET /tokens` served the hole as a `null` entry with status 200
— a listing the frontend rejects wholesale instead of the
malformed-index 503 every other bad shape gets. Both validators
now loop by index (a hole reads as `undefined` and fails), and
`decodeTokenListResponse` rejects sparse `tokens` instead of
decoding to a sparse result that threw a raw TypeError in
`collectTokenPages`. `GET /tokens` name/symbol caps also spread
the string before checking length (`[...name]` on a hostile
megabyte name); the shared `withinCodePointCap` checks UTF-16
length first, as pass 28 did in the frontend decoder.

## 4. Unknown factory options silently defaulted

Destructuring dropped typo'd options: `createPermitApi({ polciy })`
ran on the default policy, `screening: { extraReservedd }`
silently dropped the operator's reservations, and
`createPermitHttpServer({ maxQueuedPermit: 1 })` kept the default
queue bound. All three factories (`createPermitApi`,
`createPermitHttpServer`, `createPermitService`) now reject
unknown option keys at startup — for the service, before the log
file is opened. Screening extras that skeleton to nothing
(`'!!!'`, `''`) also passed startup and then failed every POST
as `invalid_screening_options`; they now refuse at startup, as
do unknown screening keys.

## 5. Page input bounds and the mid-action button lock

- The takeover proposal-id field went straight into `BigInt()`:
  a pasted megabyte of digits converted first (~180 ms at 1M
  digits) and was range-checked never. New `parseProposalId`
  length-caps before conversion (cf. `parseUnits`), strips
  leading zeros, and pins the uint256 width. `parseSlippageBps`
  gets the same length cap before trim/regex.
- Token-list "Use for takeover" buttons are created during the
  load action, after the wrapper disabled existing buttons, so
  they stayed clickable mid-action — breaking the pass-24 input
  lock. They are now born disabled while an action is in flight;
  the wrapper re-enables everything on completion.

## Assessed, no change

- Client abort during a large response, GET-with-body followed
  by a pipelined request, and wrong-content-type POST with a
  pipelined successor were probed over raw sockets: the server
  stays up, pipelining parses correctly (Node owns body framing;
  the drain cap only cuts the attacker's own socket), and HEAD
  405 bodies are stripped by Node (pass 24). No `res` error
  handler is needed for abort survival.
- `createPermitService` still opens the issuance log before the
  API constructor validates chainId/policy/screening values: an
  invalid config can create an empty log file before failing.
  The file is a valid empty log for the corrected restart, so
  this is a cosmetic side effect, not a safety issue; duplicating
  the API's validation ahead of the open risks drift.
- `authority-pk` responses keep `cache-control: no-store` like
  every API response. The blob is immutable and hash-pinned, so
  caching would be safe, but a stale cached blob after key
  rotation would fail launches against the new pinned hash until
  expiry; the launch flow fetches it once per attempt, which is
  not a load problem worth that failure mode.
- Wallet account arrays are validated in full without a length
  cap: the provider is the user's own wallet, entries are
  regex-checked, and a cap could refuse a legitimate
  many-account wallet. Malformed entries still fail closed.

## Tests

6 new cases (3 permit_api, 1 permit_http_server, 1 reader_daemon,
1 frontend_core). Off-chain suite 177/177 PASS (was 171);
`node --check web/app.mjs`; local anvil smoke passed unchanged.
No contract code changed, forge results stand (113/113).

## Not done

Hosting choice (VPS/domain, proxy rate limits + security
headers, snapshot target) and the production key ceremony
remain CC decisions; no process running anywhere, page not yet
live-wallet tested, no token issued, no money spent, nothing
deployed to mainnet, nothing synced to GitHub this round
(pass 29 awaits sync; pass 24–28 were synced earlier today).
