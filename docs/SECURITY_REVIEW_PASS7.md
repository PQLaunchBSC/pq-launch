# Security review pass 7 — takeover beneficiary edges + curve quote bounds (2026-12-29)

Scope: `RevenueTakeover.propose` beneficiary validation,
`TaxDistributor.setCreatorBeneficiary`, and `BondingCurve`
quote/buy/sell boundaries. Fixes + tests landed same round.

## Findings (fixed)

Same identity-collision class as passes 2/5/6, remaining surface:
proposal-time beneficiary validation rejected token / distributor /
takeover / factory / launchpad / curve / pair / current beneficiary,
but not the rest of the immutable system config:

- PancakeSwap factory, WBNB, distributor deployer: no token rescue
  path, so a passed proposal would trap the creator 70% forever.
- LP recipient (burn/locker): creator share burned or trapped. A
  community that genuinely wants to burn revenue can still propose a
  plain burn address; the system LP destination is not a treasury.
- Platform address: not a trap, but merging the creator 70% into the
  platform side silently turns the immutable 70/30 split into 100%
  platform, contradicting the takeover design rule that the platform
  share and split never change. (Pass 6 noted creator == platform at
  launch is harmless accounting-wise; that is a deployment choice,
  distinct from a vote rewriting the split.) Rejected at proposal
  time and re-checked in `TaxDistributor` at execution time.

All newly rejected addresses are immutable deployment config read from
the factory/distributor, so they cannot drift between proposal and
execution the way the pair can (pair keeps its execution-time check).

Curve boundary: `quoteSell`/`sell` with `grossIn` above total supply
quoted a payout capped by `realBnb` for tokens nobody can hold, and an
absurd `grossIn` overflowed the reserve product and panicked.
`quoteSell` now reverts `InvalidParams` above total supply (exactly
total supply still quotes, capped by `realBnb`); with the cap the
reserve product stays far from overflow.

## Assessed, no change

- `quoteBuy` with huge `bnbIn`: effective input is capped at the
  graduation remainder before any multiplication; refund math is exact.
- Buy/sell zero-amount, slippage, graduation partial-fill + refund, and
  sell payout cap were re-checked against the pass-5 analysis; no issue.
- Takeover: proposer == beneficiary stays allowed (community multisig
  proposing itself is legitimate); proposing the original creator back
  after a takeover stays allowed (supersede path); generic burn
  address stays allowed (explicit community choice, visible in the
  proposal).

## Tests

- `RevenueTakeover.t.sol`: mock factory gained the system getters;
  propose rejects pancakeFactory / wbnb / lpRecipient /
  distributorDeployer / platform, normal beneficiary still proposes.
- `TaxDistributor.t.sol`: platform added to execution-time bad list.
- `BondingCurve.t.sol`: `test_quoteSellRejectsAboveSupply`
  (supply+1, uint256 max quote + sell revert cleanly; exact supply
  quotes within realBnb).
- Whole-repo `forge test`: 112/112 PASS (was 111). Off-chain suite
  `node --test tools/*.test.mjs`: 88/88 PASS. Sizes: TokenFactory
  22,606 B runtime (EIP-170 margin 1,970 B), RevenueTakeover 8,379 B,
  BondingCurve 9,360 B.
