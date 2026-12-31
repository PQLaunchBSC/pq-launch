# Security review pass 39 — takeover beneficiary warnings, deploy-script residuals

Scope: the pass-38 residual (beneficiaries that are *other* tokens'
system contracts) in `tools/frontend_core.mjs` + `web/app.mjs` +
`web/config.mjs` + `web/index.html`, and a `script/Deploy.s.sol`
re-check (+ `test/DeployGuards.t.sol`, `README.md`,
`docs/ROTATION_RUNBOOK.md`). Findings reproduced before fixing
(frontend encoder accepted any beneficiary; deploy guards exercised
in `DeployGuards`).

## Frontend findings fixed

1. **Other tokens' system contracts as takeover beneficiary.** The
   contract blacklists this token's own token/curve/distributor/pair
   and the deployment contracts, but cannot recognize another
   token's — redirecting the creator share there traps or leaks it
   while the proposal looks legitimate. The page now inspects the
   beneficiary against the factory registry before proposing,
   voting FOR, or executing (`classifyTakeoverBeneficiary` in
   `frontend_core.mjs`, probes in `web/app.mjs`): a launched token
   (`distributorOf(beneficiary)` non-zero), another token's
   distributor/curve/pair (contract's `token()` cross-checked
   against `distributorOf`/`curveOf`/`pairOf`, pair also via
   `token0`/`token1` + `pairOf`), deployment contracts and
   factory-config addresses (platform, PancakeSwap factory, WBNB,
   LP recipient, distributor deployer, launchpad, takeover —
   resolved from the factory, not pinned copies), and the current
   creator beneficiary (no-op redirect) are all blocking. A
   lookalike merely answering `token()` without registry agreement
   is not identified as a system contract. An unrecognized contract
   (e.g. a multisig) warns but does not block; a plain EOA passes
   silently. Inspection failure blocks propose / vote-FOR / execute
   but not load / vote-AGAINST / withdraw, so holders can always
   oppose or exit. `web/config.mjs` now also pins `tokenFactory`,
   `verifier`, and `distributorDeployer` (test-tied to
   `deployments/chapel.json`); the page shows the warning in a
   dedicated element. Propose also refuses a token this factory did
   not launch before asking the wallet.

## Deploy-script findings fixed

2. **Mode b (`TOKEN_FACTORY`) verified getter shape, not wiring or
   identity.** Pass 31 probed economics values only: a genuine
   factory with an unwired takeover (governance bricked for every
   token), a wrong distributor deployer (every launch reverts), or
   an attacker's platform / withdrawable LP recipient wired in
   silently behind the burned one-time consumer, and the factory
   deployer — the one party who must still call `setLaunchpad` —
   was never identified or logged. The script now probes and logs
   deployer/platform/LP/Pancake/WBNB/takeover/distributor-deployer
   and all economics on every chain where readable; a readable
   takeover must point back at the factory and a readable
   distributor deployer must be a contract, on any chain. On
   mainnet, `EXPECTED_PLATFORM_ADDRESS`, `EXPECTED_LP_RECIPIENT`,
   and `EXPECTED_FACTORY_DEPLOYER` must additionally match the
   factory's immutable config, so a copied factory with correct
   economics but someone else's platform/LP/deployer is refused.
3. **`ALLOW_MAINNET` parsed only on chain 56.** A malformed value
   was silently ignored on Chapel/anvil, and a leftover
   `ALLOW_MAINNET=1` pointed at Chapel deployed a testnet stack
   with no warning; deploying with the public test authority hash
   off mainnet was likewise silent. The flag is now parsed on
   every chain, and both leftovers warn loudly.
4. **Runbook readback omitted the typo targets.** Rotation step 6
   read back only hash/consumer/pointers/creator share; it now
   requires the full expected-values readback (platform, LP
   recipient, Pancake/WBNB, takeover, distributor deployer, all
   economics) before repointing the signer. README now states the
   97/31337/56 chain allowlist instead of implying other live
   chains deploy freely.

Assessed, no change: helper init code not hash-pinned in the script
(verifier constructor pins the runtime codehash; wrong file reverts
in simulation), probe mechanics (staticcall, length-checked),
canonical Pancake/WBNB addresses still interface-probed rather than
pinned (pass 31), mode-a consumer left with the deployer
(documented), post-deploy checks simulation-only with runbook
readback as the on-chain backstop.

## Tests

1 new off-chain case (beneficiary classification matrix + page
wiring pins) and the `DeployGuards` sequential test extended with
zero-hash, unexpected-chain, malformed-flag, mainnet-blocked,
mutual-exclusion, non-contract-factory, unwired-takeover,
platform-mismatch, and a positive mainnet mode-b run. Forge
**116/116 PASS**; off-chain **214/214 PASS** (was 213);
`node --check web/app.mjs`; local anvil smoke passed
(`consumePermit` ok, replay reverts `NonceAlreadyUsed`).

## Not done

Hosting choice (incl. proxy rate limits + headers) and production
key ceremony remain CC decisions; page not yet live-wallet tested;
no production token issued, no money spent, nothing deployed to
mainnet; pass 29–39 await GitHub sync (PLAN.md mainnet platform
address still uncommitted locally and excluded).
