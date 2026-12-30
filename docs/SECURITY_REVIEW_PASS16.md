# Security review pass 16 — sell-flow ordering + wallet-before-read + launch residuals

Scope: `web/app.mjs` (buy/sell/launch/takeover entry points),
`tools/frontend_core.mjs` (quote validation, slippage, permit-request
building). Date: 2026-12-30. No contract code changed. The pure-core
findings were reproduced against the pre-fix code before fixing; the
page-ordering findings are the same class pass 15 fixed for the vote
flow, found by tracing which reads determine a transaction target or
burn a rate-limited permit slot.

## Findings fixed

1. **Wallet chain/account were asserted only inside `send()`, after
   reads that pick transaction targets and after permit issuance.**
   `launch()` applied for the rate-limited permit (1 live per
   address) before `send()` re-checked the wallet, so a network or
   account switch since `connect()` burned the live slot on a permit
   bound to an account the user was no longer on. Worse,
   `takeoverLoad()` read `proposal.token` on whatever chain the
   wallet was on, and that address became the vote flow's
   `approve()` target once `send()` confirmed the wallet was back on
   the configured chain — an allowance for a token chosen by a
   wrong-chain answer. Quotes likewise could be read on the wrong
   chain and become a min-out. Fix: `assertWallet()` now runs at the
   start of `quoteBuy`/`quoteSell`/`launch`/`takeoverPropose`/
   `takeoverLoad`, before any read that determines a target, a
   min-out, or a permit application; `send()` still re-checks
   immediately before the transaction.
2. **Sell approved before checking the seller's balance** — the
   pass-15 vote-flow bug, still present in `sell()`: approving for
   tokens the seller does not hold leaves a live allowance behind
   for a sale that then reverts. Balance is now checked before
   `approve()`, with the amounts in the error.
3. **Zero-payout sell quotes passed validation.** `quoteSell` can
   legitimately return `bnbOut = 0` (dust sale, or no real BNB in
   the curve yet); `sell()` reverts `ZeroAmount` on that, but the
   page sent the `approve()` first. `validateQuoteSell` now rejects
   a zero payout at quote time with an explanatory error;
   `validateQuoteBuy` likewise rejects a zero net output.
4. **Dust min-out floored to zero, silently removing slippage
   protection** (1 wei quoted out at 50% slippage → min-out 0).
   New `slippageMinOut` refuses a trade whose min-out would round
   to zero; buy/sell use it. The slippage field itself was parsed
   with `Number()`, which reads `''` as 0%, `'0x10'` as 16%, and
   silently rounds `'1.005'` to 101 bps; new strict
   `parseSlippageBps` (decimal, ≤2 fractional digits, 0–50%).
5. **Launch params the signer would refuse were only rejected by
   the API**, after the authority-pk fetch. `buildPermitRequest` now
   mirrors the signer's issuance bounds locally (name ≤64 / symbol
   ≤16 chars, non-empty, no leading/trailing whitespace, no
   control/invisible characters, totalSupply ≤ 1e30), so a doomed
   request fails in the page. Stricter-than-server is the safe
   direction if the policy loosens.
6. **Buy/sell/launch had no `eth_call` preflight** (takeover actions
   gained one in pass 15). All three now `simulate` before `send`
   (buy's simulation carries the BNB value), so a guaranteed revert
   — graduated curve, consumed permit nonce, expired permit — costs
   nothing instead of gas.
7. **Permit-API fetch followed redirects.** The API base is pinned
   in config; a redirect (hosting misconfiguration, http downgrade)
   would have been followed with the permit request body. Fetch now
   uses `redirect: 'error'`, matching the reader daemon's JSON-RPC
   client (pass 15).

## Assessed, no change

- Exact-amount `approve()` (not unlimited) stays: the extra
  transaction on repeat trades is the price of not leaving a
  standing allowance, and the page already explains the two-step
  flow.
- The issued-permit cache is not invalidated when launch simulation
  fails: the failure may be transient (RPC, gas balance), and
  dropping the cache would make the next click apply for a second
  permit the API refuses while the first is live. The simulation
  error is shown instead.
- Launch simulation sends the 38,112-byte authority pk in an
  `eth_call`; that is the same calldata the real transaction
  carries, and nodes that cap `eth_call` gas below ML-DSA-65
  verification cost would surface as a simulation error before any
  funds move — acceptable, and worth confirming in the live-wallet
  smoke test.

## Tests

1 new case in `tools/frontend_core.test.mjs` (zero-payout/zero-net
quote rejection, dust min-out, strict slippage parsing, local launch
bounds, and page-wiring assertions: wallet asserted before permit
application, sell balance before approve, buy/sell/launch simulated,
fetch redirect refused). Off-chain suite **122/122 PASS** (was 121),
run directly in repo; `node --check web/app.mjs`. No contract code
changed, forge results stand (112/112 at pass 13).

## Not done

Permit API hosting (incl. proxy per-IP rate limits), authority key
ceremony with CC, Chapel stack still pre-pass-3..7 bytecode, page
not yet live-wallet tested, no token issued, no money spent, nothing
deployed, nothing synced to GitHub this round (pass 9–16 await
sync; PLAN.md's mainnet platform address still uncommitted locally).
