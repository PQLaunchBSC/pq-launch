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
if [ -d vendor-verity/.git ]; then
  HEAD=$(git -C vendor-verity rev-parse HEAD)
  if [ "$HEAD" != "$PIN" ]; then
    echo "vendor-verity is at $HEAD, expected pin $PIN" >&2
    echo "Refusing to continue: check out the pin or remove vendor-verity/ and re-run." >&2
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
git clone https://github.com/ZKNoxHQ/ETHDILITHIUM vendor-verity
git -C vendor-verity checkout "$PIN"
git -C vendor-verity submodule update --init --recursive
HEAD=$(git -C vendor-verity rev-parse HEAD)
if [ "$HEAD" != "$PIN" ]; then
  echo "vendor-verity ended at $HEAD, expected pin $PIN" >&2
  exit 1
fi
echo "vendor-verity pinned at $PIN"
