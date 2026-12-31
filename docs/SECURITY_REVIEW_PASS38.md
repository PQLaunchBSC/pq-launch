# Security review pass 38 — contracts residuals, docs/runbook residuals

Scope: `src/*.sol` re-check (curve accounting, tax/pair lock, permit,
takeover, wiring) and the operator-facing docs (`README.md`,
`NOTICE.md`, `docs/LAUNCHPAD_DESIGN.md`, `docs/PERMIT_ISSUANCE.md`,
`docs/CONSUMED_NONCE_READER.md`, `docs/ROTATION_RUNBOOK.md`).
No unprivileged high/medium issue was found; the contract findings
are deployment-wiring and dust-parameter defense in depth.

## Contract findings fixed

1. **One-time wiring setters did not cross-check.** `setConsumer`,
   `setLaunchpad`, and `setFactory` only required deployer + non-zero
   + contract. Wiring is irreversible: a stale Launchpad from a
   previous deployment bricked the stack, and an arbitrary contract
   wired as launchpad gained permit-free `createToken` access. Each
   setter now requires the counterpart to point back
   (`consumer.permitContract() == this`,
   `launchpad.factory() == this`, `factory.takeover() == this`);
   a missing getter fails closed with `WiringMismatch`, slot stays
   open for the correct wiring.
2. **Factory trusted the externally deployed distributor.**
   `createToken` never verified the distributor returned by
   `distributorDeployer`; a buggy/swapped deployer returning a wrong
   split/platform/takeover would be wired silently for the token's
   life. All six config fields are now checked against factory
   config before the curve/token deploy.
3. **Per-launch identity collisions.** Platform / LP recipient /
   creator equal to this launch's distributor/curve/token/pair was
   unchecked (constructor can only check pre-existing contracts):
   platform == pair leaks the 30% as skimmable excess after
   graduation, LP recipient == pair locks graduation BNB, creator
   == curve/pair traps the 70%. Now rejected after pair creation,
   while the permit nonce still restores.
4. **Dust/oversized launch params.** Supply 2 at 85% for-sale left 1
   token on the curve — every buy rounds to zero, never graduates,
   permit burned on a dead token. Supply above the curve's 1e30 cap
   and unbounded name/symbol only reverted deep inside wiring.
   Launchpad and factory now enforce supply in [2, 1e30],
   name ≤ 256 bytes, symbol ≤ 64 bytes (issuance code-point caps at
   worst-case UTF-8 width), and the factory requires ≥ 2 tokens for
   sale, all before the permit burns.
5. **Takeover beneficiary blacklist missed permit/verifier.** Both
   have no token rescue path; the creator share would lock forever.
   `propose` now resolves LaunchPermit + verifier via the factory's
   launchpad (immutable pointers, so proposal-time rejection is
   sufficient) and rejects them; an unwired/unresolvable launchpad
   fails closed. Beneficiaries that are *other* tokens' system
   contracts remain uncheckable without a reverse registry —
   frontend warning territory, noted not fixed.
6. **`BondingCurve.initialize` ignored pair state.** A pre-registered
   pair or pre-enabled pair trading made `seedPool` revert forever
   at graduation. Initialize now requires `pair == 0` and pair
   trading disabled (the factory registers the pair afterwards).

Bytecode note: TokenFactory runtime is now 24,404 B — 172 B under
the EIP-170 limit. Future factory additions need size care (move
logic out, as the distributor deployer already does).

Assessed, no change: curve accounting invariants, reentrancy locks
and CEI order, tax classification and pair lock, permit digest
binding, takeover bar/timelock/cooldown, TaxToken surface,
PrecompileVerifier fail-closed shape. Known residuals unchanged:
repeated-failed-proposal takeover delay and permit slot-burning
(CC policy decisions), WBNB donation price skew (accepted in code
comments), no pause/rotation switch by design.

## Docs/runbook findings fixed

7. **Stale status claims.** The design docs still said nothing was
   deployed, no token issued, no authority key, and the issuance
   model awaited CC — all false since the 2026-12-27 Chapel
   deployment and CC's decisions. `LAUNCHPAD_DESIGN.md` is now
   labelled a superseded historical draft; issuance/reader/runbook
   status lines state Chapel-only deployment, the decided
   open-application + rate-limit model, and that the final
   production key ceremony/custody/hosting remain CC's calls.
   README's mainnet-precompile claim is date-bound to the
   2026-12-27 check with a re-probe instruction.
8. **Rotation runbook omitted path discipline.** It said repoint
   the signer and keep watching both stacks, but the service
   watches one stack per process and its reader state file is
   namespace-bound: reusing the old `PQ_STATE_PATH` makes the
   service refuse to start mid-incident, while a fresh
   `PQ_LOG_PATH` would reset the daily cap and split the public
   history. The runbook now pins: same log, new state + start
   block + snapshot path, second reader instance for the retired
   stack. `CONSUMED_NONCE_READER.md` records the one-stack-per-
   instance implementation fact the same way.

## Tests

3 new forge cases (param bounds, dust + bad distributor, preset
pair) plus wiring/beneficiary assertions in existing cases;
5 new off-chain cases (`tools/docs_consistency.test.mjs`) pinning
the corrected doc claims. Forge **116/116 PASS** (was 113);
off-chain **213/213 PASS** (was 208); `node --check web/app.mjs`;
local anvil smoke passed (`consumePermit` ok, replay reverts
`NonceAlreadyUsed`).

## Not done

Hosting choice (incl. proxy rate limits + headers) and production
key ceremony remain CC decisions; page not yet live-wallet tested;
no production token issued, no money spent, nothing deployed to
mainnet; pass 29–38 await GitHub sync (PLAN.md mainnet platform
address still uncommitted locally and excluded).
