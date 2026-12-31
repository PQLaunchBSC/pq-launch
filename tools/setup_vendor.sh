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
export GIT_TERMINAL_PROMPT=0
GIT_SAFE=(git -c protocol.file.allow=never -c protocol.ext.allow=never)
if [ -L vendor-verity ]; then
  echo "vendor-verity is a symlink; refusing to follow it." >&2
  exit 1
fi
if [ -d vendor-verity/.git ]; then
  HEAD=$(git -C vendor-verity rev-parse HEAD)
  if [ "$HEAD" != "$PIN" ]; then
    echo "vendor-verity is at $HEAD, expected pin $PIN" >&2
    echo "Refusing to continue: check out the pin or remove vendor-verity/ and re-run." >&2
    exit 1
  fi
  # Pass 37: HEAD at the pin is not enough — tracked files modified in
  # the working tree are what forge actually compiles.
  if ! git -C vendor-verity diff --quiet || ! git -C vendor-verity diff --cached --quiet; then
    echo "vendor-verity has tracked modifications; refusing to bless a dirty verifier tree." >&2
    echo "Inspect with: git -C vendor-verity status" >&2
    exit 1
  fi
  echo "vendor-verity already present at pin $PIN"
  exit 0
fi
if [ -e vendor-verity ] && [ -n "$(ls -A vendor-verity 2>/dev/null)" ]; then
  echo "vendor-verity/ exists but is not a git checkout; refusing to overwrite it." >&2
  echo "Move it aside and re-run." >&2
  exit 1
fi
"${GIT_SAFE[@]}" clone -- https://github.com/ZKNoxHQ/ETHDILITHIUM vendor-verity
git -C vendor-verity checkout "$PIN"
"${GIT_SAFE[@]}" -C vendor-verity submodule update --init --recursive
HEAD=$(git -C vendor-verity rev-parse HEAD)
if [ "$HEAD" != "$PIN" ]; then
  echo "vendor-verity ended at $HEAD, expected pin $PIN" >&2
  exit 1
fi
# Pass 37: every submodule must sit exactly at its recorded gitlink
# ('-' = not initialized, '+' = different commit checked out).
if git -C vendor-verity submodule status --recursive | grep -q '^[+-]'; then
  echo "vendor-verity submodules are not at their recorded commits:" >&2
  git -C vendor-verity submodule status --recursive >&2
  exit 1
fi
echo "vendor-verity pinned at $PIN"
