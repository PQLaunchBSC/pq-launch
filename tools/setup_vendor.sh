#!/usr/bin/env bash
# Fetch the pinned ML-DSA verifier upstream into vendor-verity/.
# The repository pins ZKNoxHQ/ETHDILITHIUM as a git submodule
# (see .gitmodules / NOTICE.md); if your clone has no submodule
# gitlink (e.g. it came from a web upload), run this instead:
#   bash tools/setup_vendor.sh
# then: forge test
set -euo pipefail
cd "$(dirname "$0")/.."
PIN=62886bc9dfc7dea9e0ae3a87039dd2f006a1f291
if [ -d vendor-verity/.git ]; then
  echo "vendor-verity already present; checking pin..."
  git -C vendor-verity rev-parse HEAD
  exit 0
fi
git clone https://github.com/ZKNoxHQ/ETHDILITHIUM vendor-verity
git -C vendor-verity checkout "$PIN"
git -C vendor-verity submodule update --init --recursive
echo "vendor-verity pinned at $PIN"
