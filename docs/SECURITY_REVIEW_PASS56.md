# Security review pass 56 (2027-01-02)

Scope: residuals sweep with emphasis on the pass-55 token-list
chain verification and its surroundings — `tools/frontend_core.mjs`,
`web/app.mjs`, `web/config.mjs` — plus read-only audits of the
permit API/reader error paths and the contracts. Three parallel
audits; candidates reproduced or code-path verified before fixing.
No High findings. No contract changes (the deployed Chapel stack
needs no redeploy for this pass).

## Findings fixed

1. **Token list froze on the oldest 200 tokens (medium).** The
   index is ascending by launch block and pass 55 capped
   collection at the 200-entry verification cap from offset 0, so
   once launch 201 landed, new tokens never rendered and could
   not be picked for takeover. `collectLatestTokenPages` probes
   the count with a 1-entry page and fetches the tail window
   (one re-probe if a launch moves the count mid-walk), reports
   `omitted`, and the page renders newest first with a
   "Showing latest N of M" note.
2. **Chain switch during verification went undetected
   (medium-low).** `loadTokens` asserted wallet/chain only
   before the fetch; the fetch plus up to 1,000 `eth_call`s left
   a long window to switch chains and verify against a
   same-address contract on another chain, still rendering as
   "chain-verified". The page now re-asserts after collecting
   and again after verifying, before rendering.
3. **Failed reload left the old verified list on screen
   (medium-low).** Verification failure refused the new list but
   the previous entries and their "chain-verified at block" note
   stayed, buttons re-enabled — indistinguishable from a
   successful refresh. The list and note are now cleared up
   front ("Loading token list (unverified)…").
4. **List count/completeness were pure API assertion
   (medium-low).** Entries verified individually, but the API
   could omit tokens or inflate the total. The page now reads
   `TokenFactory.tokenCount()` at the same pinned block: a
   claimed count above the chain count refuses the list; a
   count below it renders with an explicit index-lag note.
   (Omission within a lagging count remains indistinguishable
   from honest lag — see residuals.)
5. **Nonce-0 launch poisoned the whole listing (medium-low,
   pass-54 regression).** Pass 54 made the frontend decoder
   refuse nonce 0, contradicting the pass-23/41 ruling that a
   nonce-0 launch (stolen authority key / out-of-band signature)
   is a real on-chain state the index and API deliberately keep
   listed and screened. One such token in the window rejected
   the entire list forever. The decoder accepts nonce 0 again
   (block 0 stays refused); chain verification binds the entry
   regardless of nonce.
6. **`verifyTokenListOnChain` revalidation did not match its
   contract (low).** The exported shape check let duplicated
   entries, zero creator/hash, bidi-carrying or padded names,
   and entries missing nonce/blockNumber/txHash "verify" as long
   as the chain echoed them. It now mirrors the decoder's entry
   rules before any RPC call. An entry launched after the
   pinned block (new `pinnedBlock` option) is reported as
   wallet-RPC lag instead of "not launched", and workers stop
   issuing probe calls once another worker has failed instead
   of finishing orphan entries.
7. **Non-rejection send errors were treated as "not sent"
   (medium-low).** Only a malformed hash was tagged
   `txMayHaveBeenSent` (pass 24); an `eth_sendTransaction`
   internal/transport error — which can surface after broadcast
   — let a launch retry double-send against a pending tx the
   simulate could not see. Only EIP-1193 4001 (user rejected,
   `isWalletUserRejection`) now counts as proof nothing was
   sent; other send errors are tagged like the malformed-hash
   case, so the launch permit cache refuses blind reuse.
   Trade-off: pre-broadcast failures (e.g. insufficient funds)
   also require a page reload before retrying a launch —
   fail-closed, consistent with pass 24.
8. **`simulate` did not re-assert the wallet (low).** Flows
   reach simulate after long awaits (pk fetch + signature +
   POST, beneficiary probes, takeover load); a chain switch in
   that window produced a misleading "transaction would
   revert" from the wrong chain. `simulate` now asserts
   chain/account first (`send` already did).
9. **`CONFIG.launchDeployer` pinned (low).** The token list's
   system-address set omitted the launch deployer because
   config did not carry it; it is now pinned from
   `deployments/chapel.json` (web-config test) and included.

## Assessed, no change (residuals for later passes)

- Permit issuance: a persisted permit whose 201 response is lost
  cannot be recovered; the 1-live slot burns until expiry
  (default 24h). Idempotent re-issue of the same permit on a
  fresh ownership proof is the designed fix, not yet
  implemented.
- Reader does not cross-check on-chain wiring
  (`launchpad.permitContract()`, `permit.authorityPkHash()`);
  a misconfigured address with fresh state opens issuance with
  duplicate-name screening blind. Startup/poll wiring checks
  are the designed fix.
- `dirSyncPending` issuance-log entry is excluded from
  snapshots (pass 36) but still served by `GET /permits/log`,
  and the pass-54 persist circuit breaker does not cover that
  shape (one extra slot can burn). Expose a single durable-seq
  bound to both.
- Takeover beneficiary equal to *another* token's
  curve/pair/distributor/token is blocked only in the page
  (pass 39 probes); on chain, `RevenueTakeover` blacklists
  only the same token's contracts plus system singletons, so a
  direct contract call can trap creator tax. On-chain probes
  via the factory registry are possible (takeover has size
  headroom) but are a contract change needing redeploy.
- Non-launch actions (vote/withdraw/execute/propose/approve)
  have no pending-tx tracking: re-clicking before mining can
  double-send (vote can double-lock with residual allowance).
  Launch has the receipt guard; buy/sell clear the displayed
  quote. Pending-state guards are the designed fix.
- Launch does not pre-check BNB balance before applying for a
  permit, so an unfunded wallet burns its 1-live slot before
  the send fails; post-issuance failures do not remind that
  the permit is cached for same-parameter retry.
- Quote tax band: the reserve cross-check accepts net outputs
  up to the untaxed gross (pass-14 caller-exemption band), so a
  hostile RPC can overstate the displayed quote by up to the
  1% tax in the page path, where the caller is never exempt.
  Reading `taxFor` in the snapshot would pin it exactly.
- The page never verifies CONFIG wiring on chain
  (`factory.curveOf(demoToken)`, `launchpad.permitContract()`,
  `LaunchPermit.authorityPkHash()` vs config); config is
  pinned to the deployment record by test, so record and page
  could drift together.
- Token-list completeness within a lagging count, entry order
  inside the window, and `blockNumber` display remain
  API-asserted (identity fields are chain-verified; a future
  blockNumber is now caught as RPC lag). Full-window
  verification of 200 entries is 1,000 wallet `eth_call`s with
  the page locked; batching/progress is a UX residual.
- Failed permit requests do not count toward any in-process
  limit; the serial queue relies on reverse-proxy per-IP
  limits at hosting time (CC decision pending).

## Tests

- Off-chain **301 pass + 1 skipped / 302** (was 299 + 1): new
  pass-56 cases cover latest-window collection (tail window,
  empty index, count-move re-probe), verify revalidation
  (duplicates/zero/forbidden/missing fields rejected pre-RPC,
  nonce-0 entry verifies, pinned-block lag), `tokenCount`
  selector pinned against `cast sig`, send-error
  classification, and page wiring (stale-list clear,
  re-asserts, count anchor, simulate assert). The pass-54
  nonce-0 decoder assertion is reversed per finding 5.
- Forge **155/155 PASS** (no contract edits).
- `node --check web/app.mjs`; local anvil smoke passed.

## Not done

- Hosting choice (incl. proxy rate limits + headers), production
  key ceremony, BscScan API key remain CC decisions; Sourcify
  verification of the redeployed stack still to retry.
- Live-wallet smoke test with CC still pending (ownership
  signature + token-list verification included once API hosted).
- Nothing synced to GitHub this round (pass 46-56 + Chapel
  redeploy record await sync); `PLAN.md` mainnet platform
  address still uncommitted and excluded from any sync batch.
