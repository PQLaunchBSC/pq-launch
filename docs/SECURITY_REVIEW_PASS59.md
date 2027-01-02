# Security Review Pass 59 — residuals sweep (creator collisions, multi-tab, consumed-only freshness)

Date: 2027-01-02. Scope: three parallel read-only audits (contracts +
deploy, frontend, off-chain) on the pass-58 residuals, then
implementation in disjoint file sets. No High or Medium findings.
Contract bytecode changed (TokenFactory, TaxToken), so the Chapel
stack needs a redeploy to pick up the creator blacklist and the
curve-only pair-trading gate — CC's decision, joining the pass-58
redeploy question. Page-side guards work against the current stack
today.

## Contracts / deploy

1. **Creator blacklist completed** (low, defense-in-depth).
   `createToken` refused creator == distributor/curve/token/pair/
   factory/launchpad/takeover/deployers/Pancake/WBNB/chain-system but
   not permit, verifier, F1600 helper, the two verifier kernels, or
   `lpRecipient` — creator tax paid to any of them traps forever
   (takeover flushes accrued tax to the old beneficiary first).
   Unreachable through today's Launchpad (`creator == msg.sender ==
   launcher`, and none of those contracts can sign the ownership
   proof), live only under a lookalike launchpad or a future
   sponsored flow — same category as the existing list. Fix:
   `setLaunchpad` caches `permitContract`/`verifier`/`f1600Helper`
   (public getters, set once with the launchpad); `createToken`
   refuses the full known-address set up front, before deploying
   anything (a doomed launch previously burned full deployment gas
   before reverting), kernels gated on `f1600Helper != 0` so the
   precompile adapter is unaffected. Per-launch addresses stay in
   the late check.
2. **Creator == platform left open deliberately** (policy, CC
   decision pending). The platform address launching its own token
   merges the 70/30 split to 100% platform, which
   `RevenueTakeover.propose` and `TaxDistributor.setCreatorBeneficiary`
   forbid for redirected beneficiaries — but the platform token may
   legitimately launch from the platform address. Not blocked; a
   test pins that it still launches, and the page warns. CC to
   decide: block for invariant consistency, or document as an
   explicit exception.
3. **`enablePairTrading` curve-only** (low). The factory seat was
   granted but never used in production; the pair lock is
   load-bearing (pre-graduation seeding bricks `seedPool` with the
   graduation BNB trapped), so least privilege removes it.
   `setPair` keeps both seats (factory at launch, curve at
   graduation).
4. **Deploy script kernel identity** (low). The script required code
   at CREATE nonces 1/2 but not the vendor codehashes; a vendor
   creation-order change would shift every kernel blacklist one slot
   while the script still passed. It now asserts codehash equality
   with `MATRIX65_HASH`/`FUSED65_HASH`, matching the pin test.

## Frontend

5. **Multi-tab double-send** (medium-low, the pass-58 residual).
   All guard state was per-tab memory: two tabs on one wallet could
   both pass the pending guard and duplicate-buy (real BNB),
   double-lock a vote, or double-launch one permit. Fix in two
   parts: Web Locks (`navigator.locks`, `ifAvailable`) around every
   action — a second tab refuses while one is acting, with in-page
   fallback where unsupported — and a shared pending-tx record in
   localStorage keyed by chain+account, re-read at guard entry,
   written by every send path (launch included), cleared only when
   that exact hash mines. Only hash records persist (receipt-
   settleable); `sentUnknown` stays in-memory so a reload always
   exits; the permit signature is never persisted (recovery covers
   reload loss). Stored records are strict-validated in core —
   malformed blocks rather than being ignored. Residual: same
   wallet in another browser/device is invisible to the page;
   on-chain nonce/permit consumption is the backstop.
6. **Creator-collision page guard** (low). `launch()` never checked
   the connected account against the system set, so a doomed permit
   burned the 1-live slot for up to 24h before simulate reverted
   (and on the current Chapel stack creator == kernel would have
   succeeded and trapped the 70%). One shared
   `deploymentSystemAddresses(config)` in core now feeds the launch
   guard (before the permit POST), the token-list decoder, and
   beneficiary inspection, replacing three inconsistent hand-rolled
   sets. Creator == platform warns, does not refuse (see item 2).
7. **Wiring checks 21 → 29** (low). `verifyConfigWiring` now also
   pins `verifier.f1600Helper()` against a new `f1600Helper` CONFIG
   field (from `deployments/chapel.json`; fail-closed, a mainnet
   config must pin it too), verifies the demo curve's own
   token/factory/Pancake/WBNB/LP-recipient wiring (a graduating buy
   seeds LP per the curve's values, previously unverified), the
   demo token's `taxRecipient` against `factory.distributorOf`, and
   platform ≠ helper / demo distributor.
8. **Recovery trigger narrowed** (low). Expiry-margin/too-far decode
   failures triggered recovery, which returns the same permit and
   fails identically — after a second signature and a consumed
   recovery rate token; repeated clicks self-DoS'd recovery for an
   hour. Those failures now carry code `permit_expiry_out_of_range`
   and surface untagged; substitution-shaped decode failures still
   recover.
9. **Log sanitization** (low). `log()` interpolated a raw wallet
   error unsanitized (bidi/newline log spoofing); `sanitizeLogText`
   in core now covers `log()`, `fail()`, and API error formatting.
   Pending-receipt errors carry label+hash; `takeoverLoad` joins
   wiring verification.

## Off-chain

10. **Consumed-only freshness for recovery** (low-medium
    availability). One freshness gate served both readers, and a
    metadata/index failure discarded the whole poll — so a stuck
    token metadata read killed permit recovery within the staleness
    bound even though recovery never reads the launched index.
    Gates split: `getConsumed` needs freshness only; `getLaunched`
    additionally requires a complete index. Metadata failure after
    reconciliation now commits the poll with `launchedIncomplete`
    set (consumed freshness refreshes; issuance and `GET /tokens`
    stay 503; recovery serves), retries only missing tokens, and
    clears on complete fill or reorg dropping the bad token. The
    loader accepts metadata as a subset (extra metadata still
    refused) so restart does not brick; `status()` exposes
    `launchedIncomplete`/`consumedFresh`/`launchedFresh`. Wiring
    mismatch, provider disagreement, and reconciliation failure
    still block both gates. `READER_STATE_VERSION` stays 2: the
    persisted shape is unchanged and a pre-pass-59 loader already
    refuses incomplete state explicitly, while complete state
    downgrades cleanly; bumping would force a full rescan for no
    gain. Note the downgrade hazard: rolling back code after an
    incomplete-state write requires deleting state and rescanning.
11. **Reader state file permissions** (medium-low, conditional).
    Pass 58 treated issuance-log write access as signing authority;
    reader state had no mode or parent check and no symlink refusal,
    yet planted/omitted historical events are served (reconciliation
    alerts but still serves) — a planted consumed event frees a
    live slot, an omitted launch disables duplicate screening. Fix
    mirrors the log: group/other-writable state file (fstat on the
    open fd) or parent directory refuses before reading, symlinks
    refused via `O_NOFOLLOW`, legacy 0o644 still loads. The issuance
    log now also refuses symlinks (a link into a group-writable
    directory bypassed its parent check). POSIX ACL write grants
    remain invisible to mode bits — residual for seed, log, and
    state alike.
12. **Recovery consumed-check TOCTOU** (low). The consumed set was
    read before the persist await and not re-checked after, so a
    permit consumed in that window was re-delivered, breaking the
    stated never-re-delivered invariant. `getConsumed()` is re-read
    and validated after persist, before the single-use claim;
    now-consumed refuses (404), a throwing re-read fails closed
    (503), proof unburned either way.
13. **Snapshot publish skip** (low). `publishSnapshot` copied the
    whole log before the unchanged check, paying O(history) every
    interval even when skipping. The skip decision now uses the
    durable tip first; the snapshot is built only when publishing.

## Assessed / residuals

- Reader poll is still O(history) per interval, and worse than
  pass 58 stated: on an advancing chain the checkpoint changes every
  poll, so the full state file is rewritten + fsynced every poll
  (synthetic benchmark: ~22 MB state at 20k launches ≈ 0.5 s
  event-loop blocking per poll plus the write; loader refuses state
  over 256 MiB, ~230k launches, which the writer will happily write
  past). Stage A fix (dirty-flag + deferred checkpoint-only
  persists) is the pass-60 candidate; append-only/split state is
  the real long-term fix.
- Mode-b codehash pinning stops at the factory: takeover and both
  deployers are address-pinned only, and full-stack mainnet
  platform/LP/authority-hash are single-source env. Double-entry
  `EXPECTED_*` cross-checks deferred to a deploy-hardening pass.
- Chain-system address list is triplicated (factory, takeover,
  deploy script, frontend) with differing 0x71 handling; verify the
  set is still complete post-Feynman before mainnet.
- Hung HTTP handler wedges the issuance queue (needs a hung disk;
  a timeout race would break serialization safety) — documented
  residual. Recovery bucket map growth is throughput-bounded.
- Screening homoglyph tail (e.g. U+A7B4, Canadian syllabics
  lookalikes) remains the deliberately-unfolded ambiguous class.
- Pool opens ~2.81% above curve final price at 85/15 (parameter
  choice, ≲0.5% extractable) — unchanged from pass 58.

## Tests

Forge **159/159 PASS** (was 157); off-chain **347 pass + 1 skipped /
348** (was 335 + 1); `node --check web/app.mjs`; local anvil smoke
passed. TokenFactory runtime 12,563 B, TaxToken 5,489 B.
