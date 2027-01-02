# Security review pass 52 — quote gate + residuals sweep (contracts / off-chain / frontend)

Date: 2027-01-02 08:00 CST. Scope: pass 51's quote-gate residual
implemented first, then three parallel read-only audits
(contracts + deploy script, off-chain Node services, frontend).
Candidates reproduced or code-path verified before fixing. No
High findings; the headline is a functional fail-closed bug that
made the takeover UI unusable for EOA beneficiaries.

## Findings fixed

### 1. Buy/sell quote deviation gate + reserve recomputation (pass 51 residual)

Min-out was derived from a fresh quote the user never compared
against the quote they reviewed, and `validateQuoteBuy/Sell`
only checked a quote against itself — a compromised RPC could
invent any internally consistent output (shrunk net-out defeats
slippage; gross-out beyond the curve's tokens). Now:

- Quote + `reserveBnb`/`reserveToken`/`realBnb`/
  `graduationThreshold` are read at one pinned block
  (`parseBlockTag`), and the constant-product output is
  recomputed exactly as `BondingCurve` does, graduation cap and
  sell payout cap included
  (`validateQuoteBuy/SellAgainstReserves`). Mismatch fails
  closed.
- The Quote buttons record a displayed-quote snapshot
  (account/curve/input/output); buy/sell re-quote fresh and
  refuse the click if the fresh output deviates by more than
  max(1%, the user's slippage tolerance), updating the displayed
  quote so the next click is the re-confirmation
  (`assertQuoteWithinDeviation`, symmetric, rounded up). The
  sell gate runs before approve, so a moved quote leaves no
  allowance behind. Connect and completed trades clear the
  snapshot.

### 2. EOA takeover beneficiary inspection always threw (high, functional)

An EOA answers `eth_call token()` with success + empty
returndata, not a revert. `optionalAddress` decoded outside the
try, so `decodeAddress('0x')` threw on every EOA beneficiary:
propose failed outright, vote-FOR/execute were blocked as
"unknown". The most common beneficiary shape could not complete
a takeover through the UI. Fix: `decodeOptionalAddress` treats
empty returndata as getter-absent (non-empty malformed still
fails closed), and chain system addresses are excluded before
probing (precompiles answer empty too).

### 3. Chain system contracts / precompiles / F1600 helper not blocked (frontend + contract)

BSC system contracts (0x1000–0x1008, 0x2000) classified as
unrecognized contracts (warn-only); precompiles 0x01–0x0a and
the ML-DSA precompile 0x71 look like EOAs; the F1600 helper was
in no blacklist (pass 51 added it to platform/LP checks only).
Fix: `chainSystemAddressLabel` in `frontend_core` (classify
blocks on it directly, page short-circuits before ~15 probes,
config-known system addresses short-circuit too, getCode cap no
longer assumes EIP-170); frontend probes `f1600Helper()` on the
verifier; on chain, `RevenueTakeover.propose` blacklists the
helper (optional probe — the precompile adapter has no getter)
and 0x71 unconditionally.

### 4. Deploy mode b collision + return tuple (low)

Mode b never checked the external factory's platform/LP against
the helper/verifier/permit/launchpad this run deploys
(predictable CREATE addresses; platform == helper trapped the
30% silently, platform == permit only reverted at the
operator's later `setLaunchpad`, after the consumer was
burned), and returned zeros for takeover/deployers although
the validated external values were in hand. Both fixed; 0x71
added to the full-stack collision check too.

### 5. Undelivered mid-poll alerts lost when the condition cleared (medium, off-chain)

`fireAlert` retained only dedupe keys and a complete poll
cleared them unconditionally, so a provider-disagreement alarm
whose delivery failed was lost forever once providers agreed —
violating the module's at-least-once contract. Payloads are now
retained in a map and retried at every poll start until
delivered; undelivered partial-chunk alerts merge into the
completing poll instead of being cleared (an event reorged out
before completion is not re-derived). Residual: payloads are
in-memory, so a restart before delivery still loses a mid-poll
alert whose condition cleared (reconciliation alerts re-derive
from committed events and do not).

### 6. Cross-namespace name reservation freed after expiry+grace (medium-low)

Pass 51's cross-namespace reservation relied on the consumed
set containing old-namespace keys, but the production reader
only watches the current stack, and `extraLaunched` is a
rotation-time snapshot: a permit live at rotation that launched
afterwards on the old stack freed its pair after expiry + 1h
for copycat re-issue. Cross-namespace entries now reserve
permanently, holder included; the runbook documents the cost
(re-issue under a new name/symbol).

### 7. Issuance log closeSync failure bricked the log (medium-low)

`expectedSize` advanced before `closeSync`, `persistedSeq`
after: a close failure after write+fsync (NFS close-EIO) left
the line on disk counted unpersisted, and the retry appended it
again, breaking the hash chain on reopen. The entry now counts
persisted before close, and a post-durability close failure
does not report the append as failed.

### 8. Signing core did no name screening (medium-low)

Reserved-name/brand screening lived only in the API layer;
`issuePermit` itself signed `Binance`/`BNB`. The core now runs
the static reserved/brand screen unconditionally (launched-pair
duplicates stay the API's job). Not done: verifying the
returned signature against the authority pk before logging
(length-only check remains; production startup canary covers
the wrong-key case — recorded as residual).

### 9. Smaller fixes

- `classifyPrecompileProbe` discarded the `empty` answer:
  `{empty:'0x', good:1, bad:0}` confirmed the precompile. Empty
  must be the zero word; missing/garbage counts as
  contradiction.
- EIP-55 checksum on `PQ_LAUNCHPAD_ADDRESS` /
  `PQ_PERMIT_ADDRESS` and operator-script addresses (a typo'd
  launchpad silently emptied the launched index).
- Permit expiry is inclusive on chain, so `now == expiry` still
  holds the live slot (was a 1-second double-live window).
- Frontend: takeover load binds proposal distributor to the
  factory registry; vote/sell/launch summary logs before
  simulate (wallet does not decode calldata); permit expiry cap
  25h in the issue-response decoder; `encodeLaunch` recomputes
  the params hash; zero min-out encoders refuse; token-list
  duplicate (name, symbol) identity and token/creator ==
  permit contract refused; name/symbol byte caps in the list
  decoder (pass 51 residual); `isOptionalProbeRevert` anchored
  (transport errors mentioning "revert" no longer degrade);
  proposal-id uint256 bound; receipt status zero-padding
  accepted; fetch `cache:'no-store'`; C1 controls
  (U+0080–U+009F) added to the forbidden-name set in both
  copies.
- Sparse `screening.extraReserved/extraBrands` arrays passed
  startup via `.some` hole-skipping, then failed every POST;
  index-loop validation now.

## Assessed, no change / residuals

- Contract-wallet buyers/sellers without `receive()` cannot
  sell or overshoot-buy (whole tx reverts, funds safe; exact-
  amount buy / transfer-to-EOA workarounds exist). No
  pull-payment accounting added.
- Tokens sent directly to `RevenueTakeover` are locked (no
  sweep by design; vote tally is balance-delta checked).
- Reader identity-cache invalidation per poll (perf, ~100 ms at
  20k entries on the first POST after a poll) and state-file
  replacement detection beyond `isFile()` — capacity/robustness
  items, not correctness; left for a later pass.
- Name-screening coverage gaps (`wbtc/weth`, `wrapped` prefix,
  leet `9->q`, `ŧ`) and reserved-names file duplicate keys:
  screening is a floor, not a brand review; noted for the
  screening list's next revision.
- Chapel deployment still predates `LaunchDeployer` (pass 51)
  and now also the pass-52 takeover blacklist; redeploy is CC's
  call. Nothing deployed this round.

## Tests

- Forge: 153/153 PASS (same count; takeover blacklist and
  DeployGuards cases extended inside existing tests).
- Off-chain: 272 pass + 1 skipped / 273 (was 262 + 1; +10
  across frontend_core, permit_api, permit_signer,
  permit_request, operator_input, reader_daemon).
- `node --check web/app.mjs`; local anvil smoke passed.
- No token issued, no money spent, nothing deployed to mainnet
  or testnet, nothing synced to GitHub this round (pass 46–52
  await sync, awaiting CC approval; PLAN.md's mainnet platform
  address still uncommitted locally and excluded from the sync
  batch).
