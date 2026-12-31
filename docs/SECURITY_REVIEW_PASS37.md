# Security review pass 37 — operator scripts, web static page residuals

Scope: the scripts an operator runs by hand (`gen_permit_sig`,
`chapel_e2e_launch`, `gen_e2e_vector`, `check_precompile_chapel`,
`anvil_smoke.sh`, `setup_vendor.sh`) and the static page shell
(`web/index.html`). These had not had a dedicated pass; several sign
with the public fixed test seed, so their failure mode must be
fail-closed, never sign-the-wrong-thing.

## Findings fixed

1. **Blank env signed for the zero address.** `gen_permit_sig` fed env
   straight into `BigInt()`, and `BigInt('') === 0n`: a blank
   `PERMIT_ADDRESS`/`LAUNCHER` silently produced a permit bound to
   `0x000…0` instead of erroring. `chapel_e2e_launch` checked only
   that `LAUNCHER` was non-empty, so `LAUNCHER=123` signed for a
   nonsense creator. New `tools/operator_input.mjs` parses addresses
   as `0x` + 40 hex, non-zero.
2. **Test seed would sign mainnet digests.** `CHAIN_ID` was
   unrestricted, so `CHAIN_ID=56` produced a mainnet permit signed by
   the public test key. Useless against a correctly deployed
   LaunchPermit (deploy refuses the test authority hash on 56), but
   such an artifact must never exist. Signing is now limited to local
   anvil (31337) and Chapel (97), the two chains where the test key
   is documented to live.
3. **ABI words could widen.** A nonce/expiry `>= 2^256` produced a
   33-byte "word" that silently shifted every following calldata
   offset; a negative value produced a `-1` hex word. Uints are now
   decimal-digits-only, capped at `MAX_SAFE_INTEGER` (so JSON Number
   metadata stays exact), and `operatorWordHex` range-checks uint256.
4. **Signer drift failed late.** Neither signing script compared the
   vendored signer's pk hash against the pinned value; drift would
   only surface as an on-chain revert. Both now assert against
   `test/fixtures/e2e_permit.json` / `deployments/chapel.json`, and
   `chapel_e2e_launch` also cross-checks its hardcoded stack against
   `deployments/chapel.json` at runtime (pass 13 pinned it in tests
   only).
5. **Calldata output clobbered files.** `chapel_e2e_launch` wrote to
   `argv[2]` with default flags: an existing file (or a symlink onto
   one) was truncated, and extra/missing args were not checked. Now
   exactly one arg, `flag: 'wx'`, mode `0o600` (the file carries a
   live permit signature).
6. **Fixture regeneration silently re-pinned.** `gen_e2e_vector`
   overwrote the pinned test vector unconditionally; a drifted
   vendored signer would be absorbed into the fixture instead of
   noticed. Regeneration must now be byte-identical, or the operator
   inspects the drift and re-runs with `--force`. (Verified:
   regeneration today is byte-identical, no fixture diff.)
7. **Precompile probe could declare mainnet ACTIVE on empty-input
   evidence.** The old verdict treated `empty -> 0` as active, which
   only proves something responds at `0x71`; it also returned the
   first answering RPC, so one stale endpoint decided the verdict.
   The probe now queries every endpoint, validates JSON-RPC shape and
   hex results, validates fixture field widths up front (a truncated
   digest previously read as "inactive"), and classifies via
   `classifyPrecompileProbe`: `confirmed` requires valid→1 and
   tampered→0 with no contradicting endpoint; disagreements read as
   `conflicting`, empty-only as `inactive`, anything else
   `inconclusive` — never "active".
8. **Anvil smoke could broadcast to a pre-existing node.** Fixed
   `/tmp/*-pqbsc.*` paths followed pre-planted symlinks, `PORT` was
   unvalidated, the readiness loop proceeded even if anvil died
   (e.g. port already taken by another local node, which then
   received the `--broadcast --unlocked` deploy), and an empty
   `PERMIT_ADDR` flowed into the signer (see finding 1). Now: private
   `mktemp -d`, numeric port 1024–65535, anvil pid must stay alive,
   chain id must be 31337 before broadcast, `PERMIT_ADDR` shape
   checked, and the script cd's to the repo root.
9. **`setup_vendor.sh` blessed dirty/symlinked trees.** HEAD at the
   pin was checked, but tracked working-tree modifications — what
   forge actually compiles — were not; a symlinked `vendor-verity`
   would be followed; submodule URLs could reach `file:`/`ext::`
   transports; submodules were not verified at their gitlinks. All
   now refused/disabled (`protocol.file.allow=never`,
   `protocol.ext.allow=never`, `GIT_TERMINAL_PROMPT=0`). Note: the
   local tree currently has a tracked `foundry.lock` modification
   inside `vendor-verity`, so the script now correctly refuses here
   until that is inspected/reverted by the operator.
10. **Static page residuals.** Buttons had no explicit `type` (a
    future `<form>` would turn wallet actions into submits); numeric
    inputs lacked `inputmode`; CSP relied on `default-src 'none'`
    alone for object/worker/manifest. All pinned now, plus a test
    that every id `app.mjs` looks up exists exactly once in the HTML.

## Assessed, no change

- `connect-src 'self' https:` stays until the permit API is
  same-origin (documented in the HTML since pass 22).
- No `maxlength` on name/symbol inputs: limits are in code points
  (256/64 in `frontend_core`), `maxlength` counts UTF-16 units and
  would block legitimate astral-plane names; the core validates.
- `gen_e2e_vector` constants remain fixed test values by design.

## Tests

7 new cases (6 in `tools/operator_input.test.mjs`, 1 in
`tools/web_config.test.mjs`). Off-chain suite **208/208 PASS** (was
201); `node --check web/app.mjs`; `bash -n` on both shell scripts;
negative live checks: `CHAIN_ID=56` refused, blank `PERMIT_ADDRESS`
refused, calldata write onto an existing file refused (`wx`),
`setup_vendor.sh` refuses the locally dirty vendor tree. Local anvil
smoke passed unchanged (`consumePermit` ok, replay reverts
`NonceAlreadyUsed`). No contract code changed; forge results stand
(113/113).

## Not done

Hosting choice (incl. proxy rate limits + headers) and production key
ceremony remain CC decisions; page not yet live-wallet tested; no
token issued, no money spent, nothing deployed to mainnet; pass
29–37 await GitHub sync (PLAN.md mainnet platform address still
uncommitted locally and excluded).
