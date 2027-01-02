# Security review pass 51 — residuals sweep (contracts / off-chain / frontend)

Date: 2027-01-02 06:00 CST. Scope: three parallel read-only audits
(contracts + deploy script, off-chain Node services, frontend),
candidates reproduced or code-path verified before fixing. The
headline finding is a deployment blocker the previous 50 passes
created and missed.

## Findings fixed

### 1. TokenFactory exceeded EIP-170 — stack undeployable (high)

Pass 50's `setLaunchpad` collision checks pushed `TokenFactory`
runtime to 25,098 B, 522 B over the 24,576 B EIP-170 limit
(`forge build --sizes`, margin −522). Any full-stack deployment
would have failed at factory CREATE. Three layers missed it:
`forge test` does not enforce EIP-170 on test deployments (151/151
green), `DeployGuards` only exercised pre-broadcast revert paths,
and the anvil smoke runs mode a (permit trio, no factory).

Fix: curve + token creation moved out of the factory into a new
standalone `LaunchDeployer` (`src/LaunchDeployer.sol`), same seam
pattern as `TaxDistributorDeployer`. The factory takes it as a new
immutable constructor input (zero/EOA/platform/LP collisions
rejected), calls it in `createToken`, and verifies the returned
curve/token immutable config (economics, creator, tax recipient,
name/symbol, supply placement) before wiring — a swapped deployer
returning getter-wrong contracts is refused, not wired silently.
`RevenueTakeover`'s beneficiary blacklist and the frontend
beneficiary inspection gained the launch deployer (frontend probe
is optional so pre-pass-51 factories without the getter still
inspect). Creator equal to any system contract (factory, launchpad,
takeover, either deployer, Pancake factory, WBNB) is now also
refused at launch — it trapped the creator 70% the same way.

Result: TokenFactory runtime 12,831 B (margin 11,745 B),
LaunchDeployer 17,694 B. Regression pins: runtime-size assertions
for every stack contract in `TokenFactory.t.sol`, and a positive
full-stack `Deploy.run()` case in `DeployGuards.t.sol` (mode c had
never succeeded in tests before).

Deploy-script residuals from the same audit, fixed alongside:
platform/LP colliding with the F1600 helper (in no blacklist
before) is checked post-deploy where simulation still precedes
broadcast; mode b probes `launchDeployer()` and, on mainnet, pins
`EXPECTED_TAKEOVER` / `EXPECTED_DISTRIBUTOR_DEPLOYER` /
`EXPECTED_LAUNCH_DEPLOYER` identities (previously interface-probed
only, so a copied factory with a malicious takeover or
getter-correct fake deployers wired in behind the burned consumer).

### 2. Duplicate-name screening died at key/stack rotation (medium)

Pending-permit name reservation skipped log entries from other
namespaces, and the launched index only covers the current stack —
after rotation (same log retained per runbook), a live old-stack
permit no longer reserved its (name, symbol) pair and an
already-launched old-stack token could be re-issued verbatim on the
new stack. Fix: reservation is now cross-namespace (consumed check
still uses each entry's own namespace key), and screening accepts
`extraLaunched` pairs wired from a new optional
`PQ_RESERVED_NAMES_FILE` env (validated fail-closed at startup,
path collision-checked); `docs/ROTATION_RUNBOOK.md` gained the
export-and-carry step.

### 3. Reader poll TOCTOU on mid-poll reorg (medium)

A poll validated events against fork A, then committed fork B's
checkpoint hash if the chain reorged mid-poll; the next poll saw a
canonical checkpoint and never walked back, leaving orphan
consumed/launched events served forever and canonical events in
the scanned range permanently missed. Fix: before persist, the
daemon re-reads the finalized header — height regression or a
hash change at the poll-start finalized height aborts the poll
without persisting (legitimate advancement still commits; the
hash chain covers chunk ranges).

### 4. Freshness config had no upper bounds (medium-low)

`PQ_STALENESS_MS` / `PQ_CONFIRMATIONS` / `PQ_POLL_MS` accepted
values up to ~24.8 days / 10,000, silently voiding the
name-reservation grace assumption (reader stale 5 min stops
issuance; grace is 1 h). Caps now: confirmations ≤ 100, staleness
≤ 30 min, poll ≤ 5 min.

### 5. Takeover actions acted on fields, not the displayed proposal (high, frontend)

Vote/withdraw/execute reloaded by the id/token input fields, so
editing the id box (or "Use for takeover") after loading proposal
#5 and clicking Vote FOR silently approved and locked funds into a
different proposal/beneficiary than the one on screen. Fix:
actions refuse unless fields still match the displayed snapshot
(`assertTakeoverFieldsMatchSnapshot` in `frontend_core.mjs`), load
aligns the token field with the displayed proposal, and "Use for
takeover" clears the snapshot.

### 6. Beneficiary probe failed open on timeout/malformed (medium-high, frontend)

`optionalAddress` caught every error, so a `token()` probe timeout
or malformed return downgraded a curve/distributor beneficiary to
"unrecognized contract, warn only" and propose / vote-FOR /
execute proceeded — against pass 39's intent. Fix: only a genuine
revert (EIP-1193 code 3 or revert message) counts as "no such
getter"; transport errors and malformed returndata fail inspection
closed.

### 7. Hand-typed addresses skipped EIP-55 checksum (medium, frontend)

Mixed-case beneficiary/token addresses with a one-digit typo
encoded fine. `addressWord` now verifies the EIP-55 checksum for
mixed-case addresses (all-lower/all-upper still accepted).

### 8. Buy/sell min-out never displayed (medium, frontend, partial)

The slippage floor is now logged before simulate/send. Not done:
comparing the fresh quote against the previously displayed quote
and forcing re-confirmation on large deviation, and quote
magnitude cross-checks against curve reserves — recorded as
residuals below.

## Assessed, no change / residuals

- Buy/sell fresh-vs-displayed quote deviation gate and quote
  magnitude sanity (finding 8 remainder): needs a displayed-quote
  state design; min-out display landed first.
- Takeover vote near `votingEnd` can still orphan an approve
  (gas + allowance residue, no third-party theft path).
- GET routes have no concurrency bound (log page ≤ 5000 entries);
  per-IP limits remain the proxy's job (pass 18), aggregate/slow
  reads are a capacity concern, not correctness.
- Reader metadata fetch failure discards the chunk's scan progress
  (availability amplification under a persistent fault; fail-closed
  by design, gate stays shut).
- Token-list decoder name cap counts code points, not bytes
  (display only; propose has the registry check).
- Chapel deployment predates `LaunchDeployer`; the deployed stack
  is unchanged. A redeploy is needed to pick up pass-51 contracts
  (testnet decision for CC; nothing deployed this round).

## Tests

- Forge: 153/153 PASS (was 151; +2: EIP-170 size pins,
  bad-launch-deployer/collisions; DeployGuards gained the positive
  full-stack run inside its existing test).
- Off-chain: 262 pass + 1 skipped / 263 (was 253 + 1; +9 across
  permit_api, permit_service_main, reader_daemon, frontend_core).
- `node --check web/app.mjs`; local anvil smoke passed.
- No token issued, no money spent, nothing deployed to mainnet or
  testnet, nothing synced to GitHub this round (pass 46–51 await
  sync, awaiting CC approval; PLAN.md's mainnet platform address
  still uncommitted locally and excluded from the sync batch).
