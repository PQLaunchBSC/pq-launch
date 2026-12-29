# Security review pass 6 — permit replay/binding + distributor split (2026-12-29)

Scope: `LaunchPermit`, `Launchpad`, `TaxDistributor`, and the deployment
config surface in `TokenFactory` / `script/Deploy.s.sol`. Review was
read-only at 08:00; fixes + tests landed at 10:00 the same day after CC
approved running build/tests/commit in the repo (see PROGRESS.md
2026-12-29 10:00 entry).

## Assessed, no issue found

- Replay/binding: digest binds DOMAIN + chainId + permit-contract address
  + launcher + params hash + nonce + expiry; params hash pre-hashes the
  string fields so field boundaries cannot shift. Nonce is marked before
  the external verifier call (CEI) and restored by revert on bad
  signature. Only launcher or the set-once consumer can consume, so a
  front-runner cannot burn someone else's permit; the launcher burning
  their own permit directly (without launching) is self-harm only and
  does not create a duplicate-launch path (`tokenOf` is only set by an
  actual launch, and a fresh permit is required to retry).
- Launchpad: creator == launcher == msg.sender and params-hash equality
  are checked before burning; sentinel + reentrancy lock block same-params
  reentry through the factory; factory return is validated (non-zero,
  has code, not previously launched, not a system contract, metadata and
  supply match the permitted params via STATICCALL views). A revert
  inside a `try` success block (metadata/supply mismatch) propagates and
  is not swallowed by the `catch`, so validation cannot fail open.
- TaxDistributor split: `_split` floors the creator share with the same
  overflow-safe decomposition as TaxToken; dust goes to platform;
  creator + platform always sums to the full balance. `distribute` is
  permissionless with fixed destinations, updates cumulative totals
  before transfers, and reverts atomically if either transfer fails.
  TaxToken has no transfer hooks, so no reentrancy callback exists on
  the real token path. Creator beneficiary == platform is harmless
  (two exact transfers to the same address).

## Findings (deployment misconfiguration, fail-closed candidates)

Same class as pass 5 (identity collisions), one level up: the per-token
contracts now reject colliding identities, but the factory-level config
addresses are only checked for zero / contract-ness, in both
`TokenFactory`'s constructor and `Deploy.s.sol`'s env validation.

1. `platform` may equal `takeover`, `pancakeFactory`, `wbnb`,
   `distributorDeployer`, the factory itself, or `lpRecipient` (the burn
   address in production config). Platform share sent to any of those is
   trapped or burned, and the split is immutable — a fat-fingered
   `PLATFORM_ADDRESS` at mainnet deployment would silently burn or lock
   the platform's 30% on every token forever.
2. `lpRecipient` may equal `platform`, `takeover`, `pancakeFactory`,
   `wbnb`, or the factory. `BondingCurve.initialize` rejects
   lpRecipient == curve/token and `seedPool` rejects lpRecipient == pair,
   but LP minted to the factory/takeover is trapped (no rescue path —
   effectively burned, but skimmed donations are trapped with it), and
   LP minted to `platform` would hand the platform withdrawable LP,
   contradicting the burn-LP design.
3. `LaunchPermit`'s constructor accepts `authorityPkHash == 0`.
   `Deploy.s.sol` already refuses a zero env value, so this is
   defense-in-depth only: a zero pin bricks the deployment (only the
   empty blob hashes to a value the verifier then rejects), it cannot
   fail open. Worth a constructor check for consistency with the other
   wiring guards.

## Fixes (landed 2026-12-29 10:00 CST)

- `TokenFactory` constructor: reject `platform` equal to any of
  {takeover, pancakeFactory, wbnb, distributorDeployer, address(this),
  lpRecipient} and `lpRecipient` equal to any of {platform, takeover,
  pancakeFactory, wbnb, distributorDeployer, address(this)} with
  `InvalidParams`. Note TokenFactory runtime was 22,448 B at pass 5
  (2,128 B EIP-170 margin); re-check size after adding checks.
- `LaunchPermit` constructor: revert on zero `authorityPkHash`
  (`ZeroAuthorityPkHash`).
- Tests: `test_constructorRejectsIdentityCollisions` covers every
  collision class above (self-collision via a fresh deployer whose first
  CREATE address is predictable) plus a happy-path config still
  deploying; `test_constructorRejectsZeroAuthorityPkHash`. Full suites:
  forge 111/111, off-chain 88/88. TokenFactory runtime unchanged at
  22,448 B (constructor checks live in init code; EIP-170 margin
  2,128 B).
