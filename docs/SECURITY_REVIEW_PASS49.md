# Security review pass 49 — contract fuzz / invariant sweep

Date: 2027-01-02 02:00 CST. Scope: `src/BondingCurve.sol`,
`src/RevenueTakeover.sol`, `src/TaxToken.sol` and
`src/TaxDistributor.sol` under randomized inputs, at the production
parameters CC fixed (virtual reserve 5 BNB, graduation 16 BNB, 85%
of supply for sale, 1% buy / 1% sell tax, 70/30 creator/platform
split, 35%-of-supply takeover bar; the mainnet path in
`script/Deploy.s.sol` pins exactly these values). The unit suites pin
examples; this pass adds fuzz and invariant coverage in
`test/FuzzInvariants.t.sol` and hunts for counterexamples to the
accounting identities. No counterexample was found and no contract
code changed; the new coverage is the deliverable, and the assessed
items below record why the suspicious-looking paths are safe.

## New coverage

14 new forge tests: 11 fuzz, 2 unit, and 1 invariant suite with 2
invariant functions (handler-driven randomized buy/sell sequences
across 3 actors, ghost accounting from observed balance deltas).

- BondingCurve invariant campaign: after every randomized buy/sell,
  the LP reserve is untouched (curve token balance == LP reserve +
  curve reserve), `reserveBnb == virtual + realBnb`, real BNB never
  exceeds the threshold and equals both the ghost ledger and the
  contract balance, graduation implies real BNB == threshold exactly,
  the constant product never decreases, and supply is conserved
  across curve / actors / tax recipient.
- BondingCurve fuzz: quote == execution for buys of any size
  (including graduation overshoot, exact refund, tax exactly
  floor(gross / 100)); buy-then-sell-all round trips never profit
  from any prior state; the graduating buy partially fills to
  exactly the threshold, refunds the overshoot, leaves the LP
  reserve intact and halts trading; sell pricing is on the net
  post-tax amount with floor tax; `quoteBuy` splits any input
  (including `type(uint256).max`) into effective + refund without
  overflow.
- RevenueTakeover fuzz: the pass bar is exactly FOR >= ceil(35% of
  supply) AND FOR >= 2 * AGAINST over the whole vote space;
  `forVotesNeeded` is the exact ceiling for arbitrary supplies
  (including non-divisible ones); locked weight is conserved in the
  contract and withdrawal returns it exactly; execution is refused
  1 second before the 48h timelock and allowed across the whole
  14-day window, the accrued tax flushes under the old beneficiary,
  and the next proposal opens exactly at the cooldown end (7 days
  after voting end, or 7 days after a late execution).
- TaxToken / TaxDistributor fuzz: `taxFor` classification over all
  ten counterparty classes (only market-to-wallet and
  wallet-to-market pay, exactly floor(amount / 100); seeding,
  tax-recipient and internal movements exempt), exact at
  `type(uint256).max`; actual transfers conserve supply and move
  exactly amount - tax / tax; the distributor split over the whole
  balance and creator-share space floors the creator share, sends
  dust to the platform, always sums to the balance, and pays out
  exactly once.

## Assessed, no change

- Sell payout cap never binds in reachable states: the uncapped
  constant-product payout is already below the real BNB collected,
  because aggregate net tokens that can be sold back are bounded by
  gross tokens sold minus the 1% taxes, and the virtual reserve
  keeps aggregate sell value under aggregate buy value. The fuzz
  suite asserts the uncapped quote never exceeds `realBnb`; the cap
  stays as defense in depth, not load-bearing accounting.
- Dust tax floor: transfers under 100 wei of token pay 0 tax
  (floor). At production parameters this cannot be used to dodge
  tax: 1 wei of BNB buys roughly 1.7e8 wei of token at curve open
  and still roughly 9.6e6 wei near graduation, so a sub-100-wei
  gross buy is unreachable, and a dust sell's payout floors to 0 and
  reverts with the tokens staying with the seller (asserted in the
  round-trip fuzz). The dust numbers are parameter-specific; the
  mainnet deploy path pins the parameters.
- Direct token donation to the curve: sell-taxed on the way in,
  sits above the LP + curve reserve invariant, and does not move
  pricing, `realBnb`, or sell quotes (new unit test). Donated tokens
  stay locked in the curve; they cannot be sold back out or dilute
  sellers. Forced BNB was already covered by the existing unit
  suite and remains excluded by state-tracked `realBnb`.
- Sandwich / MEV around curve trades is market risk, not a contract
  flaw: buy/sell take caller slippage floors, and the frontend
  derives min-out from a fresh quote minus the chosen slippage and
  refuses a zero min-out. No contract change.
- Takeover beneficiary blacklist, pair re-check at execution, and
  taxed-market-voter shortfall were closed in earlier passes and
  were not re-litigated; the fuzz suite pins the bar, windows and
  cooldown around them. The repeated-failed-proposal delay stands as
  CC decided in pass 45 (no proposal bond).
- Residual coverage limits: the invariant handler drives buy/sell
  only; `seedPool` remains covered by the graduation unit suite, not
  by an invariant campaign. Fuzzing ran at production parameters;
  a testnet deployment with different economics would need the dust
  argument re-checked.

## Tests

14 new forge tests in `test/FuzzInvariants.t.sol`. Forge
**130/130 PASS** (was 116); off-chain **253 pass + 1 skipped / 254**
(unchanged); `node --check web/app.mjs`; local anvil smoke passed
(`SMOKE OK`, replay reverted `NonceAlreadyUsed`). A deeper run of
the new file only also passed: 1024 fuzz runs per fuzz test and
invariant runs raised to 256 at depth 128. No token issued, no money
spent, nothing deployed to mainnet, nothing synced to GitHub this
round (pass 40-45 were synced on 2027-01-01 evening; pass 46-49
await sync, correcting the stale pass 40-48 range in earlier
entries; PLAN.md mainnet platform address still uncommitted
locally).
