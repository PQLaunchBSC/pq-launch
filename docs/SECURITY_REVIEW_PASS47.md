# Security review pass 47 — setup_vendor residuals, docs link rot, smoke port

Date: 2027-01-01 22:00 CST. Scope: `tools/setup_vendor.sh` and
`tools/docs_consistency.test.mjs` (both deferred from pass 46), plus
the foreign-anvil smoke-port race also deferred there. Every finding
reproduced in a throwaway fixture repo before fixing; the fixture
cases are now `tools/setup_vendor.test.mjs`.

## Findings fixed

1. **skip-worktree / assume-unchanged hid verifier edits**
   (`setup_vendor.sh`): the existing-tree check was HEAD + tracked
   `diff --quiet`. Setting `--skip-worktree` (or `--assume-unchanged`)
   on a vendor source file and editing it on disk passed both checks —
   the script blessed a tree forge would compile differently from the
   pin. `ls-files -v` tags are now required to be all `H`, in the
   vendor tree and recursively in its submodules.
2. **Untracked files and uninitialized submodules passed**: an
   untracked Evil.sol under src/, or a deinitialized `lib/forge-std`,
   still got "already present at pin". A single
   `status --porcelain=v1 --untracked-files=all --ignore-submodules=none`
   must now be empty (covers staged/modified/untracked/dirty
   submodule, superseding the diff pair), and the submodule-gitlink
   check that only ran for fresh clones now runs for existing trees
   too (`-`/`+` status refused).
3. **Legitimate submodule checkouts refused**: `[ -d vendor-verity/.git ]`
   is false for `git clone --recurse-submodules` trees, where `.git`
   is a gitdir-pointer file — the script told those users to move the
   tree aside. File or directory is accepted now, `.git` symlinks
   refused, and `--show-toplevel` must resolve to `./vendor-verity`
   itself so a plain directory cannot borrow the parent repo.
4. **Inherited `GIT_*` environment redirected the checks**:
   `GIT_DIR`/`GIT_WORK_TREE`/`GIT_INDEX_FILE` pointed HEAD/status at
   another repo than the tree on disk; `GIT_CONFIG_*` and a
   `~/.gitconfig` `url.insteadOf` could rewrite the clone URL. The
   script now unsets the redirecting variables (including the
   numbered `GIT_CONFIG_KEY_*`/`VALUE_*`), sets
   `GIT_CONFIG_GLOBAL`/`SYSTEM=/dev/null`, and applies the safe `-c`
   set (protocol bans plus `core.fsmonitor=`, `core.hooksPath=/dev/null`,
   `diff.external=`, `credential.helper=`) to every git invocation,
   not just clone/submodule-update.
5. **Fresh clone materialized the default branch** before checking
   out the pin; now `clone --no-checkout`, first tree on disk is the
   pin, then submodules, then the same `verify_vendor` as existing
   trees.
6. **Doc path rot unchecked** (`docs_consistency.test.mjs`):
   `NOTICE.md` referenced `` `src/ZKNOX_dilithium65.sol` `` and
   `` `src/ZKNOX_mldsa_wire.sol` ``, which exist only under
   `vendor-verity/src/` — fixed in NOTICE, and backtick repo paths
   plus relative markdown links in README/NOTICE/docs are now
   existence-checked. The pass-45 ownership proof is pinned as
   landed (`ownershipDeadline`, 401 `ownership_proof_failed`, no
   opt-out, EOA-only) so a status refresh cannot reopen it silently.
7. **Foreign anvil on the smoke port** (`anvil_smoke.sh`): a
   pre-existing node on chain 31337 could answer `cast chain-id`
   before our anvil noticed the bind failure. The port is now
   connect-probed before starting anvil and a pre-listening port is
   refused outright (verified live against a foreign anvil).

## Assessed, no change

- Vendor origin URL is not checked for existing trees: content is
  pinned by commit hash, origin is irrelevant once HEAD + clean tree
  + submodule gitlinks verify.
- `foundry.lock` remains modified in the local vendor tree, so the
  script still refuses locally — correct behaviour, unchanged.
- Fresh-clone path cannot be exercised offline (hardcoded GitHub
  URL, deliberately no override); covered by the shared
  `verify_vendor` and the fixture tests for the existing-tree path.

## Tests

6 new off-chain cases (4 setup_vendor fixture tests, 2 docs
consistency). Off-chain **249 pass + 1 skipped / 250** (was
243 + 1 / 244). Forge **116/116 PASS**. Local anvil smoke passed,
including foreign-port refusal. No token issued, no money spent,
nothing deployed to mainnet, nothing synced to GitHub this round
(pass 40–47 await sync; PLAN.md mainnet platform address still
uncommitted locally).
