# Security review pass 54 (2027-01-02)

Scope: full sweep — contracts (`src/`, `script/`), off-chain tools (`tools/*.mjs`),
frontend (`web/`, `tools/frontend_core.mjs`). No high/critical findings. Every
finding below was reproduced before fixing.

## Contracts

- **Dust-supply graduation trap (low, confirmed by throwaway forge test).** The
  minimum viable supply was 3 wei-token (`tokensForSale = 2`): a 10 BNB buy left
  `reserveToken = 1`, after which every buy quoted `grossOut = 0` and reverted —
  including the exact amount that would reach the 16 BNB graduation threshold.
  The curve could never graduate and buyer BNB was trapped unless the sole
  holder sold back at a forced loss. The issuance layer authorized this (floor
  was 3 everywhere). Fix: `MIN_TOTAL_SUPPLY = 1e21` (1,000 whole tokens) in
  `Launchpad.launch` and `TokenFactory.createToken`, plus a derived
  graduation-reachability bound for arbitrary factory economics
  (`tokensForSale * virtualBnbReserve >= (virtualBnbReserve + graduationThreshold)^2`),
  which guarantees the final wei needed to graduate always quotes >= 1
  token-wei from every reachable state. Issuance floor raised 3 -> 1e21 in
  `frontend_core`, `permit_request` (incl. policy lower bound),
  `permit_ownership`; `permit_api`/`permit_signer` inherit via `POLICY`.
  Boundary tests: floor-1 reverts in both paths (nonce unburned), floor supply
  buys to graduation and seeds.
- **Factory system-contract collisions (low).** `TokenFactory` constructor now
  refuses all equal pairs among {pancakeFactory, wbnb, takeover,
  distributorDeployer, launchDeployer} and each vs `address(this)`. Deploy
  script pins canonical PancakeSwap V2 factory
  (`0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73`) and WBNB
  (`0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c`) on chainid 56 in both deploy
  modes, before interface probes (a lookalike fake-WBNB answering the probe
  would trap graduation BNB). No canonical addresses existed in the repo
  before; testnet/anvil unchanged.
- **`lpTokenReserve()` stale after seeding (info).** Now returns 0 once
  `poolSeeded`; the balance invariant holds in both phases.

Checked clean: curve rounding (floors favor curve, round trip cannot profit),
graduation vs real Pancake V2 (pass-53 skim fix verified), TaxToken pair lock,
RevenueTakeover voting, LaunchPermit digest/replay, wiring/access control,
reentrancy, EIP-170/3860 sizes (TokenFactory 12,981 B).

## Off-chain

- **Undelivered partial-chunk alert lost on poll failure (medium,
  reproduced end-to-end).** On a complete poll, merged alerts that failed
  delivery sat in a local cache promoted only at commit, while
  `pendingPartialAlerts` was cleared immediately; if the poll then threw
  (metadata/persist/finalized recheck), a reorged-out partial-chunk alert was
  never re-derived and never delivered, breaking at-least-once. Fixed:
  undelivered pending list survives any post-reconciliation throw.
- **Persist-outage backlog (medium-low).** During a persist fault every POST
  still signed and appended an unpersisted entry; Sybil launchers could grow
  the backlog unboundedly and squat name pairs on recovery. Circuit breaker:
  if the log tip is unpersisted at POST start, flush first; flush failure
  503s before proof/screening/signing.
- **Duplicate consumption bricked restart (low-medium).** Two finalized
  `PermitConsumed` events with the same (launcher, nonce) were committed by
  the poll but refused by `loadState` on restart — the daemon bricked itself.
  Loader now accepts duplicate consumedKeys (duplicate tx:logIndex still
  refused); serving the consumed set is the safe direction.
- **RPC timeouts halved getLogs ranges (low).** The production client's own
  15 s abort mapped to `rpc_error`, defeating the `rpc_timeout` halving
  exemption. Abort/timeout rejections (fetch and body read) now map to
  `rpc_timeout`.
- **Duplicate JSON keys in log/state (low).** Issuance-log lines and reader
  state were `JSON.parse` last-wins (reserved-names and HTTP bodies were
  already strict). Scanner moved to leaf module `tools/json_strict.mjs`;
  both formats now refuse duplicate keys.
- **Unbounded lists (low).** `screening.extraLaunched` capped at 100k entries
  (startup refuses above); `PQ_RPC_URLS` provider count capped at 8.
- **FIFO/symlink races on log/state paths (low).** First append creates with
  `O_CREAT|O_EXCL|O_WRONLY` + fstat; log/state reads use
  `O_RDONLY|O_NONBLOCK` + fstat + bounded fd read, matching pass 53's
  seed/reserved-names treatment. A FIFO planted after open no longer hangs
  the process synchronously forever.
- **Reorg walk-back alert (residual closed).** Finalized-checkpoint walk-back
  now fires `checkpoint_reorg_walkback` (from/to block, dropped counts,
  per-checkpoint dedupe key) before rescan — a finalized reorg means the
  finality assumption failed and operators should hear about it.
- Forbidden-char regex copies in `permit_api` synced to the widened pass-54
  set (below).

Checked clean: ownership proof binding/replay window, rate limits and
slot-burning, HTTP layer, signer core, name screening floor, operator
scripts, injection classes (prototype pollution, ReDoS, SSRF, path traversal).

## Frontend

- **Takeover snapshot reads unpinned (medium).** `takeoverLoad`, beneficiary
  inspection and vote reads used unpinned `latest` across ~15-20 sequential
  calls; voting could end mid-inspection and still send an `approve()` before
  the vote reverted. All reads in one load now pin a single block tag with
  freshness + number verification (`pinnedHead()`, shared with curve
  snapshots); `validateTakeoverSnapshot` derives the exact expected status
  from `votingEnd` vs block timestamp and refuses mismatches.
- **Displayed quote did not bind slippage (medium-low).** Editing the
  slippage field after quoting silently widened the deviation gate and
  min-out floor. Snapshot now stores `slippageBps`; mismatch re-confirms
  like an input change. Quote text shows input, output, min-out, slippage.
- `assertQuoteBlockFresh` verifies block number equals the pinned tag.
- `send()` pins `chainId` in tx params.
- **Token-list identity (low).** Tag chars (U+E0000-E007F), variation
  selectors (U+FE00-FE0F) and annotation chars (U+FFF9-FFFB) added to the
  forbidden-name set (frontend_core + permit_request + permit_api copies) —
  `Moon` vs `Moon<U+E0061>` previously rendered identically as distinct
  tokens. Nonce/blockNumber 0 rejected; token/creator equal to known system
  or chain-system/precompile addresses refused.
- Permit 201 with undecodable body now carries the slot-burned/24h warning.
- Pre-sign logs: buy echoes BNB input/refund; approves log
  spender/amount/token and warn the allowance stays live; withdraw logs
  proposal id + locked amount.
- Beneficiary inspection resolves factory `deployer()` as blocking (operator
  EOA no longer classifies as a plain community wallet). Note: inspection now
  makes a mandatory `deployer()` call; a deployed factory predating that
  getter fails closed — confirm against the Chapel factory before relying on
  it.
- Banner/config guard: chainId 56 refuses to start under the Chapel
  "no real funds" banner; banner text derives from CONFIG.

Checked clean: XSS (textContent only, CSP), amount parsing, exact-amount
approvals, permit flow validation, quote deviation gate, transport caps.

## Tests

- forge **155/155 PASS** (was 153).
- Off-chain **297 pass + 1 skipped / 298** (was 280 + 1).
- `node --check web/app.mjs`; local anvil smoke passed (real ML-DSA-65
  consume + replay refusal).

## Residuals / not done

- Token-list chain verification remains API-asserted (pass-53 warning stands);
  page-side `isLaunchedToken` + metadata cross-check is the designed upgrade,
  not yet implemented.
- Live-wallet smoke test with CC still pending (ownership signature included);
  Chapel redeploy decision now also covers pass-53/54 contract fixes.
- Hosting choice, production key ceremony, BscScan API key remain CC decisions.
- Nothing synced to GitHub this round (pass 46-54 await sync approval);
  PLAN.md's mainnet platform address still uncommitted and excluded.
