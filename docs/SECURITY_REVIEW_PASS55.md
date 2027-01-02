# Security review pass 55 (2027-01-02)

Scope: token-list chain verification — the pass-53/54 residual.
`tools/frontend_core.mjs`, `web/app.mjs`. No contract changes.

## Finding closed: token list was API-asserted, not chain-verified

`GET /tokens` entries were strictly decoded (deployment match,
shape, duplicates, system addresses) but nothing checked them
against the chain: a compromised or misconfigured permit API
could substitute a copycat token address under a real launched
token's name/symbol, and the page would render it — including
the "Use for takeover" button. The pass-53 mitigation was a
warning line telling users to verify addresses elsewhere.

## Fix

- `verifyTokenListOnChain(tokens, call, { launchpad })` in
  `tools/frontend_core.mjs`: for every entry, at one pinned
  block, all five must agree with the API's assertion or the
  whole list is refused (rendering the verified subset would
  silently hide the entry the API lied about):
  - `Launchpad.isLaunchedToken(token) == true`
  - `Launchpad.tokenOf(launchParamsHash) == token` — binds the
    entry to the exact permit parameters that launched it, so
    even a genuinely launched token cannot be relabelled with
    another launch's identity
  - `token.name()`, `token.symbol()`, `token.creator()` equal
    the listed values
- Strict ABI string decoder (`decodeAbiString`): canonical
  offset, contract byte caps (name 256 / symbol 64), exact
  padded length, zero padding, fatal UTF-8 — a hostile RPC
  answer cannot smuggle trailing bytes or replacement chars
  past the equality check. Selectors pinned against `cast sig`.
- Bounded work: verification is 5 `eth_call`s per token, so the
  render cap drops from 5,000 to `TOKEN_LIST_VERIFY_CAP = 200`
  (page size and collection cap both use it; 4 tokens verified
  concurrently, sequential calls per token). Entries past the
  cap are reported as truncated and never rendered unverified.
- Page wiring (`web/app.mjs` `loadTokens`): wallet connected +
  on the configured chain asserted first (verification reads go
  through the wallet RPC), list fetched, verified at a pinned
  head block, and only then rendered. The note under the list
  now states the verification block instead of the old
  API-asserted warning. Trade-off: the list now needs a
  connected wallet, where before it rendered API data alone.

## Live check against the redeployed Chapel stack

Read-only `cast call` against the pass-54 Chapel redeploy
(Launchpad `0x3bea8664f5cca61Db9a91Fb7ed1E5706e0D584e9`, demo
token `0x0854f68437fa017e896028f04fc1757b54d3ab4e`):
`isLaunchedToken` returns true; `name()` / `symbol()` /
`creator()` answer as expected. The getters the verifier needs
exist on the deployed stack. Full in-page verification still
needs the permit API hosted (no `/tokens` to verify against)
and a live wallet.

## Tests

- Off-chain **299 pass + 1 skipped / 300** (was 297 + 1): new
  cases cover honest verification, every substitution
  (not-launched, tokenOf pointing elsewhere, name/symbol/
  creator mismatch), malformed returndata, RPC failure,
  undecoded/oversized input, strict ABI-string shapes, and
  page wiring (assert + cap + pin + verify-before-render).
- Forge **155/155 PASS** (unchanged; no contract edits).
- `node --check web/app.mjs`; local anvil smoke passed.

## Residuals / not done

- Hosting choice (incl. proxy rate limits + headers), production
  key ceremony, BscScan API key remain CC decisions; Sourcify
  verification of the redeployed stack still to retry.
- Live-wallet smoke test with CC still pending (ownership
  signature + token-list verification included once API hosted).
- Nothing synced to GitHub this round (pass 46-55 + Chapel
  redeploy record await sync); `PLAN.md` mainnet platform
  address still uncommitted and excluded from any sync batch.
