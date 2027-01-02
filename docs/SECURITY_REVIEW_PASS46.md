# Security review pass 46 — shell smoke residuals, ownership-proof getter, web-config pinning

Date: 2027-01-01 20:00 CST. Scope: `tools/anvil_smoke.sh`,
`tools/permit_ownership.mjs` (pass-45 follow-up), `tools/web_config.test.mjs`.
Findings 1 and 6 reproduced before fixing (1 live: over-long PORT
proceeded past the range check; 6 via the new regression test, which
failed before the fix and passes after).

## Findings fixed

1. **Over-long PORT bypassed the range check** (`anvil_smoke.sh`):
   `PORT=99999999999999999999999` made `[ "$PORT" -lt 1024 ]` error
   with "integer expression expected", the `if` swallowed the exit
   code, and the script proceeded. PORT length is now capped at 5
   digits before any arithmetic comparison.
2. **TMPDIR interpolated into python source**: `$TMPDIR_SMOKE` was
   spliced into `python3 -c "...open('$TMPDIR_SMOKE/permit.json')..."`
   (and consume.json); a quote in TMPDIR broke the string literal.
   Paths now pass via argv (`sys.argv[1]`).
3. **Replay failure reason not checked**: any `cast send` failure
   counted as a passing replay, so a dead node mid-smoke could print
   SMOKE OK. The replay log must now contain `NonceAlreadyUsed`.
4. **LaunchPermit address pattern accepted non-hex** (`0x` + 40 `?`)
   and never checked the address holds code (stale broadcast record).
   Hex character class now, plus a non-empty `cast code` check;
   `launchParamsHash`/`blob`/`signature` shape-checked before use.
5. **HOME unset crashed under `set -u`** with no clear message; now
   an explicit error.
6. **Getter-backed deadline split** (`permit_ownership.mjs`):
   `verifyPermitOwnershipProof` window-checked one `deadline` read,
   then `normalizeArgs(args)` re-read it for the digest — a getter
   could present an in-window deadline to the check and a far-future
   one (signed) to the digest. Args are now snapshotted with the
   checked deadline pinned, and the normalized value re-asserted.
   (Production HTTP path passes a plain object; exported-function
   hardening, same class as pass 42/43 getter findings.)
7. **Web-config test pinning gaps**: CSP assertions were substring
   matches (`script-src 'self' https://evil.example` passed); CSP
   directives now parsed and pinned exactly. CONFIG key set pinned,
   `chainName` tied to `chapel.network`, demo token/curve checked
   non-zero/distinct/checksummed, duplicate button `type` attributes
   refused, and the id-lookup regex widened to digits/`-`/`_` and
   double quotes.

## Assessed, deferred to a later pass

- `setup_vendor.sh`: existing-checkout path checks HEAD + tracked
  diff but not submodule gitlinks, untracked files, or
  skip-worktree bits; `GIT_DIR`-style env can redirect discovery;
  fresh clone materializes the default branch before pinning. The
  local vendor tree is currently dirty (foundry.lock) and the script
  correctly refuses; not touched this round.
- `docs_consistency.test.mjs`: relative-link rot unchecked; pass-45
  ownership proof not pinned in doc consistency.
- Foreign anvil pre-occupying the smoke port on chain 31337: startup
  race remains (pid-alive + chain-id checks narrow it); refusing a
  pre-listening port is a candidate fix.

## Tests

2 new off-chain cases. Off-chain **243 pass + 1 skipped / 244**
(was 241 + 1 / 242). Forge unchanged (no contract code touched,
116/116 stands). Local anvil smoke passed, including the stricter
replay-reason check. No token issued, no money spent, nothing
deployed to mainnet, nothing synced to GitHub this round
(pass 40–46 await sync; PLAN.md mainnet platform address still
uncommitted locally).
