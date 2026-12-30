# Security review pass 24 — web/app.mjs residuals + permit HTTP adapter

Scope: `web/app.mjs`, `tools/frontend_core.mjs` (wallet-response
validation), `tools/permit_http_server.mjs`. Date: 2026-12-30.
No contract code changed. Findings reproduced before fixing where
the code path is executable off-chain; page-wiring findings were
verified against source and pinned by tests, as in passes 15/16.

## 1. Cached launch permit could be sent twice

The permit cache exists so a retry after a wallet rejection reuses
the rate-limited permit. It was never invalidated or marked after
a successful send: clicking Launch again while the first launch
tx was still pending reused the same permit and sent a duplicate
launch. The pre-send `eth_call` simulation cannot catch this — it
reads `latest`, which excludes the pending tx — so both sends
succeed at the wallet and one reverts `NonceAlreadyUsed` on chain
at the user's gas cost. (After mining, the simulation does catch
it; the pending window is the hole.)

The cache entry now records the sent tx hash, and reuse is gated
on `eth_getTransactionReceipt` via the new core
`validateTxReceipt`: pending refuses with the hash, success
clears the cache and reports the token already launched, reverted
allows reuse (the launch tx reverts atomically, so the permit
nonce was never consumed). A send whose hash came back malformed
— a tx may exist that the page cannot track — is tagged
`txMayHaveBeenSent` in `send()` and marks the entry
`sentUnknown`, which refuses reuse until the user checks the
wallet and reloads. A plain wallet rejection records nothing, so
the original retry path is unchanged. `validateTxReceipt` fails
closed on a receipt for a different hash or without a `0x0`/`0x1`
status, so a confused/hostile wallet RPC cannot unlock reuse by
substituting a reverted receipt.

## 2. Permit expiry margin checked against a stale clock

`launch()` captured `nowSeconds` before the authority-pk fetch
and the permit POST, then passed it to
`decodePermitIssueResponse`. Each fetch may take up to
`FETCH_TIMEOUT_MS` (15 s), so the margin check could pass for a
permit already inside the 10-minute margin at decode time
(reproduced: expiry 620 s after the captured clock, 590 s after
the real clock, accepted). The cached-permit checks likewise ran
before the pk fetch. Decode now uses a fresh clock, and a final
margin check on a fresh clock runs for both paths immediately
before simulation.

## 3. fetchJson swallowed body transport failures

A timeout/reset mid-body was caught and returned as `json: null`,
indistinguishable from a proxy's HTML error page. For
`POST /permits` that meant a 201 whose body was cut in transit
surfaced as a generic decode error while the permit had in fact
been issued — signature unrecoverable, 1-live slot burned for up
to 24 h, and nothing told the user. Body-read failures now throw
(`HTTP <status> response body unreadable: ...`); `json: null`
means only "body arrived whole but is not JSON". The permits
POST wraps transport failures with an explicit may-have-been-
issued warning instead of inviting a retry that can only 409.

## 4. Inputs and dynamic buttons stayed live during an action

Pass 15 serialized actions by disabling the action buttons, but
inputs remained editable and the token list's dynamically created
"Use for takeover" buttons remained clickable while an action was
in flight. Several flows read fields after an await (vote amount
after `takeoverLoad`, slippage after the quote), so editing
during a wallet prompt could change what the in-flight action
sends. The guard now disables every `button, input` in the page
and re-queries on release (loadTokens creates buttons mid-action).

## 5. HTTP adapter: unbounded maxBodyBytes; queue bound checked late

`maxBodyBytes` had no upper bound (`Number.MAX_SAFE_INTEGER` was
accepted, reproduced), so a misconfigured caller could re-enable
the unbounded body buffering the 16 KiB default exists to
prevent — the same width-disagreement class as pass 23, one layer
up. It is now capped at 1 MiB (a permit request is a few hundred
bytes).

The issuance-queue bound was only checked after the body had been
read and parsed: with the queue full, a malformed body still got
400 instead of 429 (reproduced), i.e. the server did body work
for requests it was going to refuse anyway. The bound is now
pre-checked before reading the body (drain + 429); the post-parse
check remains authoritative for requests that fill the queue
while their bodies are in flight.

## Assessed, no change

- `HEAD` on a known route returns 405 with a JSON content-length;
  verified over a raw socket that Node strips the body and a
  pipelined follow-up response stays clean — no response
  smuggling on keep-alive.
- Absolute-form/asterisk-form request targets, trailing/double
  slashes, and percent-encoded paths do not match `/permits` and
  fail closed as 404/405. Duplicate `content-type` headers join
  into a non-JSON value and 415.
- No RPC timeout in the page: re-enabling buttons while a wallet
  request is still pending would invite duplicate sends; a
  hanging wallet prompt is user-controlled and stays blocking.
- Disconnect during issuance (vs while queued) still cannot be
  undone; documented in the adapter header since pass 18.

## Tests

2 new cases (receipt classification + page-wiring pins;
maxBodyBytes cap + queue-full pre-check over real HTTP).
Off-chain suite **152/152 PASS** (was 150); `node --check
web/app.mjs`; local anvil smoke passed unchanged. No contract
code changed, forge results stand (113/113 at pass 22).
