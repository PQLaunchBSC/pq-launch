# Security Review Pass 58 — residuals sweep (recovery hardening, wiring memo, kernel blacklist)

Date: 2027-01-02. Scope: three parallel read-only audits (off-chain
services, frontend, contracts + deploy script) focused on pass-57
additions (permit recovery, wiring cross-checks, pending-tx guard) and
remaining residuals, then implementation in disjoint file sets. No
High or Medium findings. Contract bytecode changed (TokenFactory,
RevenueTakeover), so the Chapel stack needs a redeploy to pick up the
kernel blacklist — CC's decision; the page-side kernel block works
against the current stack today.

## Off-chain

1. **Recovery was an unlimited signer-work path** (medium-low). Fresh
   proofs are free to mint, recovery touched no quota, and each call
   runs ECDSA recovery + a full ML-DSA-65 sign inside the serialized
   issuance queue (~30 req/s from one wallet saturates issuance; per-IP
   proxy limits don't help). Fix: per-launcher token bucket (burst 5,
   refill 5/hour, in-memory) keyed on the proven launcher, peeked after
   proof verification, token consumed atomically with the single-use
   proof claim; 404/503 attempts cost no token. 429 `rate_limited`.
2. **Log-write access became signing authority via recovery**
   (low-medium, conditional). Recovery re-signs any well-formed live
   log entry matching proven params, skipping screening/quota by
   design, and the hash chain is unkeyed — so a forged entry plus
   restart yields a genuine signature. The log was created 0o644 with
   no permission check. Fix: `openIssuanceLog` refuses a
   group/other-writable log file or parent directory (mirroring the
   seed check) before any read/truncate; new logs created 0o600;
   legacy 0o644 logs still open (readability unrestricted). Snapshot
   stays 0o644 (public mirror). One test fixture moved its log path
   out of tmpdir (1777).
3. **Recovery blocked by an unrelated persist backlog** (low-medium).
   Recovery flushed the entire backlog first, so a durable entry's
   recovery 503'd while a later entry was stuck. Fix: recovery only
   requires the matched entry's durability (best-effort flush, then
   idempotent `persistLogEntry(entry)` + `seq <= persistedLogSeq`
   check); issuance keeps the hard circuit breaker.
4. **Screening homoglyph gaps** (low). Verified bypasses Ƃinance,
   Binanȼe, BinancƎ, Ⱦether, Ȼake, USDȻ, ƂNB, WƂTC and Lisu-letter
   variants. Added ƃ→b, ȼ→c, ǝ→e, ⱦ→t plus a full Lisu-block audit
   (every letter clearly rendering as Latin) and ~40 Cherokee
   lookalikes. Note: ꓠ renders as N, not Q, so it folds to n
   (`Biꓠance` now screens; `PꓠLaunch` reads "PNLaunch" and is not a
   PQLaunch copycat). Mirrored/rotated forms deliberately not folded.

## Frontend

5. **Wiring memo poisoned by mid-verification chain switch**
   (medium-low). The memo was written before the final
   `assertWallet()`; reads taken on a wrong chain (same-address clone
   stack) marked the real stack verified. Fix: memo assigned only
   after the final assert succeeds, no await in between; test pins
   the ordering.
6. **Send-error tagging bypass** (low). Only object errors got
   `txMayHaveBeenSent`; string/number wallet rejections bypassed the
   pending guard, and frozen error objects threw on assignment,
   masking the original error untagged. Fix: `wrapSendError` wraps
   every non-4001 failure in a new tagged Error (message/code/cause
   preserved, wallet object never mutated); 4001 passes through
   untouched as proof-of-no-send; throwing getters can't fake a 4001.
7. **Pending-tx message had no exit** (low). A wallet-cancelled or
   replaced tx never mines and blocked all non-launch flows until
   reload, unmentioned. Message now says so.
8. **Pancake/WBNB pointers unverified** (low). Wiring checks covered
   CONFIG pointers + economics but not the factory's
   `pancakeFactory()`/`wbnb()` immutables — a deploy-time paste error
   would seed graduation LP into a fake pair. Fix: chain-keyed
   `EXPECTED_PANCAKE_WIRING` pinned in code (Chapel values from
   `deployments/chapel.json`, mainnet canonical values copied from the
   deploy script's pins; tests parse both sources so they cannot
   drift), unknown chain fails closed before any call. Checks 19 → 21.
   Live read-only check against the Chapel stack: 21/21 pass.
9. **Verifier kernels blocked as beneficiaries** (low, page side).
   The ML-DSA verifier's two kernel contracts (CREATE nonces 1, 2)
   have no rescue path. `deriveCreateAddress` /
   `verifierKernelAddresses` in frontend_core (cast-verified vectors);
   beneficiary inspection blocks both before probing. Platform equal
   to a kernel or pinned Pancake/WBNB also refuses in wiring.

## Contracts / deploy

10. **Kernel blacklist on chain** (low). New `src/VerifierKernels.sol`
    derives kernel addresses from the verifier (CREATE nonces 1/2,
    fragility documented); `RevenueTakeover.propose` refuses kernel
    beneficiaries, `TokenFactory.setLaunchpad` refuses kernel
    platform/LP (and now also the F1600 helper, previously deploy-
    script-only). Checks gate on the `f1600Helper()` probe answering
    non-zero (route B identification; precompile adapter unaffected).
    Deploy script checks pre-broadcast and requires code at both
    derived addresses post-deploy. Pin test asserts derived addresses'
    codehashes match the vendor kernel hashes, so a vendor creation-
    order change fails the suite instead of stale-dating the list.
11. **Mode-b factory codehash pin** (low). External factory was
    trusted via getter probes only; a lookalike answering expected
    getters with different `createToken` behavior would receive the
    one-time permit consumer. Mainnet mode b now requires
    `EXPECTED_FACTORY_CODEHASH` matching `TOKEN_FACTORY.codehash`
    before broadcast. Testnet unchanged.
12. **EIP-170 pins extended** (info). Size pin test now also covers a
    launched curve/token/distributor, verifier, helper, and both
    kernels. TokenFactory 13,921 B, RevenueTakeover 9,931 B.

## Assessed / residuals

- Recovery availability still bounded by full reader-poll health
  (metadata failure eventually stales `getConsumed`); a consumed-only
  freshness view is future work. Wiring-mismatch blocking recovery is
  correct fail-closed.
- Reader poll is O(history) event-loop work (clone + stringify + hash
  of full state every poll); fine at current scale, dirty-flag
  optimization deferred.
- Pending guard / action lock / permit cache are single-tab memory;
  multi-tab double-send remains possible (same class as the recorded
  reload limitation). BroadcastChannel sharing deferred.
- `TokenFactory.createToken` creator-collision check doesn't cover
  creator == permit/verifier/helper/kernels (creator share would trap
  the same way); permit/verifier aren't resolved there today.
  Follow-up candidate.
- Pool opens ~2.81% above curve final marginal price at CC's 85/15
  parameters (continuity at ~84.65/15.35); extractable arbitrage
  ≲0.5% net on small size against a 16 BNB pool. Parameter choice,
  not a bug — flagged for awareness only.
- Log permission re-check at persist time not added (open-time check
  plus chain verification and file-identity checks cover the plant
  scenario at next open).

## Tests

Forge **157/157 PASS** (was 155); off-chain **335 pass + 1 skipped /
336** (was 328 + 1); `node --check web/app.mjs`; local anvil smoke
passed; live Chapel wiring read-back 21/21.
