# Security review pass 8 — frontend permit flow + wallet session (2026-12-29)

Scope: `web/app.mjs` launch/trade/takeover flows and the permit-issue
response handling in `tools/frontend_core.mjs`; Launchpad
factory-return validation re-checked (no change, see below).

## Findings fixed

1. **Wallet chain/account only checked at connect time.** `connect()`
   verified the chain once and recorded the account before the chain
   switch succeeded. If the user later switched network in the wallet
   (or rejected the switch), `buy()` would send real BNB to the Chapel
   curve address on whatever chain was selected. Fix: `send()` now
   re-checks `eth_chainId` and the selected account immediately before
   every transaction (`assertWallet`), and `connect()` records the
   account only after the switch succeeds (empty account list is an
   explicit error).

2. **Permit-issue response was trusted as returned.** The page encoded
   `issued.params`/`issued.permit` verbatim. On chain the signature
   binds whatever params come back, so a compromised or misconfigured
   permit API could get the user to sign a launch for a different
   name/symbol/supply/creator than they typed. Fix:
   `decodePermitIssueResponse` in `tools/frontend_core.mjs` validates
   the response against the exact request body (name, symbol, supply,
   creator, launcher, metadata hash), requires a non-zero params hash,
   an unexpired permit, a 3,309-byte ML-DSA-65 signature, and a sane
   log sequence, returning normalized bigints for `encodeLaunch`.

3. **Permit slot burned before the authority-pk fetch.** `launch()`
   applied for a rate-limited permit (1 live per address, 3/day) and
   only then fetched `GET /authority-pk`; a pk-endpoint failure wasted
   the slot, and any retry (wallet rejection, failed send) applied for
   a second permit the API would refuse while the first was live.
   Fix: fetch + verify the pk blob first, and cache the issued permit
   keyed by the exact request body for reuse on retry until expiry.

4. **Non-JSON API errors surfaced as opaque SyntaxErrors, and buttons
   stayed live during async sends.** A proxy/hosting HTML error page
   broke `res.json()`; a double-click could send two buys/votes/
   launches. Fix: `fetchJson` parses defensively and reports the HTTP
   status / API error code; each button disables while its action is
   in flight.

## Re-checked, no change

- Launchpad factory-return validation: zero/EOA/sentinel, duplicate,
  system-contract (launchpad/permit/factory/verifier), and
  name/symbol/supply mismatch all revert with the permit nonce
  restored; metadata views are STATICCALLs via `view` interface.
  Supply allocation (who holds it) remains unchecked by design — that
  rule is the curve/factory's, already covered in earlier passes.
- Quotes still `eth_call` with `from` = connected account; min-out
  still derives from a fresh quote, never the stale display value.

## Tests

- 1 new case: `decodePermitIssueResponse` happy path + substituted
  name/supply/creator/launcher/metadata, expired permit, zero params
  hash, short signature, malformed nonce/logSeq.
- Off-chain suite `node --test tools/*.test.mjs`: **89/89 PASS**
  (was 88). `node --check` on `web/app.mjs` + `tools/frontend_core.mjs`.
- No contract code changed; `forge test` re-run: **112/112 PASS**.

## Residual

- Page still not exercised against a live wallet/API (needs CC on
  Chapel + hosted permit API). The in-memory permit cache does not
  survive a page reload; a reload after issuance still hits the
  1-live-permit refusal until expiry (documented behavior, 24h TTL).
