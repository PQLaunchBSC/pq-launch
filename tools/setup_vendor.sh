#!/usr/bin/env bash
# Fetch the pinned ML-DSA verifier upstream into vendor-verity/.
# The repository pins ZKNoxHQ/ETHDILITHIUM as a git submodule
# (see .gitmodules / NOTICE.md); if your clone has no submodule
# gitlink (e.g. it came from a web upload, where .gitmodules alone
# does not make `git clone --recurse-submodules` fetch anything),
# run this instead:
#   bash tools/setup_vendor.sh
# then: forge test
set -euo pipefail
cd "$(dirname "$0")/.."
PIN=62886bc9dfc7dea9e0ae3a87039dd2f006a1f291
# Pass 37: never follow a symlinked vendor-verity (clone/checkout would
# write into the link target), never prompt for credentials, and never
# let a submodule URL reach local files or ext:: transports.
# Pass 47: inherited GIT_* environment can redirect every git call
# below (GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE point HEAD/status at a
# different repo than the tree forge compiles; GIT_CONFIG_* and
# ~/.gitconfig url.insteadOf can rewrite the clone URL). Drop the
# environment and the user/system config, and pin the config keys
# that make git execute helpers (fsmonitor, hooks, external diff,
# credential helpers) on every invocation, not just clone.
export GIT_TERMINAL_PROMPT=0
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_SYSTEM=/dev/null
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE \
  GIT_PREFIX GIT_CEILING_DIRECTORIES GIT_DISCOVERY_ACROSS_FILESYSTEM \
  GIT_CONFIG GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
while IFS= read -r _v; do unset "$_v"; done \
  < <(compgen -e | grep -E '^GIT_CONFIG_(KEY|VALUE)_' || true)
GIT_SAFE=(git -c protocol.file.allow=never -c protocol.ext.allow=never
  -c core.fsmonitor= -c core.hooksPath=/dev/null -c diff.external=
  -c credential.helper= -c core.pager=cat)
if [ -L vendor-verity ]; then
  echo "vendor-verity is a symlink; refusing to follow it." >&2
  exit 1
fi

# A checkout is only blessed if the tree forge compiles is exactly the
# pin: HEAD, every tracked file (no skip-worktree / assume-unchanged
# bits hiding on-disk edits from diff/status), no staged, modified or
# untracked files, and every submodule initialized at its recorded
# gitlink with the same index-bit discipline (pass 47; pass 37 checked
# HEAD + tracked diff for existing trees and submodule gitlinks only
# for fresh clones).
verify_vendor() {
  local head lsfiles sub_lsfiles status sub_status
  if ! head=$("${GIT_SAFE[@]}" -C vendor-verity rev-parse HEAD 2>/dev/null); then
    echo "vendor-verity git metadata is unreadable; refusing." >&2
    echo "Remove vendor-verity/ and re-run." >&2
    exit 1
  fi
  if [ "$head" != "$PIN" ]; then
    echo "vendor-verity is at $head, expected pin $PIN" >&2
    echo "Refusing to continue: check out the pin or remove vendor-verity/ and re-run." >&2
    exit 1
  fi
  lsfiles=$("${GIT_SAFE[@]}" -C vendor-verity ls-files -v)
  sub_lsfiles=$("${GIT_SAFE[@]}" -C vendor-verity submodule foreach \
    --recursive --quiet 'git ls-files -v' 2>/dev/null || true)
  # ls-files -v tags: 'H' = cached normally; 'S' = skip-worktree,
  # lowercase = assume-unchanged. Anything else hides edits.
  if printf '%s\n%s\n' "$lsfiles" "$sub_lsfiles" | grep -qv '^H \|^$'; then
    echo "vendor-verity index has skip-worktree/assume-unchanged entries; refusing." >&2
    echo "Inspect with: git -C vendor-verity ls-files -v | grep -v '^H '" >&2
    exit 1
  fi
  status=$("${GIT_SAFE[@]}" -C vendor-verity status --porcelain=v1 \
    --untracked-files=all --ignore-submodules=none)
  if [ -n "$status" ]; then
    echo "vendor-verity tree is not clean (modified/staged/untracked/submodule):" >&2
    printf '%s\n' "$status" | head -20 >&2
    echo "Refusing to bless a dirty verifier tree. Inspect with: git -C vendor-verity status" >&2
    exit 1
  fi
  sub_status=$("${GIT_SAFE[@]}" -C vendor-verity submodule status --recursive)
  if printf '%s\n' "$sub_status" | grep -q '^[+-]'; then
    echo "vendor-verity submodules are not at their recorded commits:" >&2
    printf '%s\n' "$sub_status" >&2
    exit 1
  fi
}

# Pass 47: a submodule checkout has .git as a FILE (gitdir pointer),
# not a directory — the old [ -d vendor-verity/.git ] test refused
# every `git clone --recurse-submodules` tree. Accept file or dir,
# but prove the discovered worktree really is vendor-verity itself
# (a plain directory inside this repo would discover the parent).
if [ -e vendor-verity/.git ]; then
  if [ -L vendor-verity/.git ]; then
    echo "vendor-verity/.git is a symlink; refusing to follow it." >&2
    exit 1
  fi
  top=$("${GIT_SAFE[@]}" -C vendor-verity rev-parse --show-toplevel 2>/dev/null || true)
  top_phys=$(cd "$top" 2>/dev/null && pwd -P || true)
  if [ "$top_phys" != "$(pwd -P)/vendor-verity" ]; then
    echo "vendor-verity git worktree resolves to '$top', not ./vendor-verity; refusing." >&2
    exit 1
  fi
  verify_vendor
  echo "vendor-verity already present at pin $PIN"
  exit 0
fi
if [ -e vendor-verity ] && [ -n "$(ls -A vendor-verity 2>/dev/null)" ]; then
  echo "vendor-verity/ exists but is not a git checkout; refusing to overwrite it." >&2
  echo "Move it aside and re-run." >&2
  exit 1
fi
# Pass 47: --no-checkout so the upstream default branch is never
# materialized; the first tree written to disk is the pin itself.
"${GIT_SAFE[@]}" clone --no-checkout -- https://github.com/ZKNoxHQ/ETHDILITHIUM vendor-verity
"${GIT_SAFE[@]}" -C vendor-verity checkout "$PIN"
"${GIT_SAFE[@]}" -C vendor-verity submodule update --init --recursive
verify_vendor
echo "vendor-verity pinned at $PIN"
