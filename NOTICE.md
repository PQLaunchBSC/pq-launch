# NOTICE — Third-Party Code and Unaudited Disclaimer

## This repository's own code
`src/`, `test/`, `script/`, `tools/`, and `docs/` are pq-bsc's own code
(MIT; see the SPDX header in each file).

## Upstream verifier (vendor-verity/, not currently committed with this repo)
- Source: ZKNoxHQ's ETHDILITHIUM / ZKNOX ML-DSA verifier implementation
  (ML-DSA-44/65/87). This project actually references
  `src/ZKNOX_dilithium65.sol` (deployment / end-to-end tests) and
  `src/ZKNOX_mldsa_wire.sol` (wire-key evaluation tests), plus its
  `lib/forge-std`, `lib/InterfaceVerifier`, and JS signing dependencies
  (@noble/post-quantum, etc.).
- License: MIT, Copyright (c) 2025 ZKNoxHQ. If the public repository
  redistributes any of this code in any form, that copyright and license
  notice (the full upstream `LICENSE`) must be retained.
- **Unaudited**: the upstream README states "experimental work, not
  audited: DO NOT USE IN PRODUCTION, LOSS OF FUND WILL OCCUR". This
  project carries the same disclaimer: the current code is for
  technical validation and public development only; **no token has been
  issued and nothing has been deployed to mainnet**. Mainnet deployment
  and token issuance require CC's approval and a separate audit
  assessment.

## How the public repository should reference it (to be done; assessed 2026-12-27)
- Current state: `vendor-verity/` (~161M) and `vendor-ethdilithium/`
  (~40M) are excluded via `.gitignore`, so a standalone clone of the
  current commits cannot build.
- Recommendation: **a git submodule pointing at the upstream repository,
  pinned to a specific commit**, rather than vendoring the whole 161M
  tree into this repo. Reasons: small size, verifiable source and
  version, clear license attribution, controlled upstream updates.
  Cost: cloning needs `--recurse-submodules`, and the README build steps
  must say so.
- Must verify before doing it: the upstream repository URL and the exact
  commit the current vendored copy corresponds to (if the local copy has
  no .git record, it must be diffed file by file against upstream before
  pinning — do not fill this in from memory), and whether the nested
  forge-std/InterfaceVerifier submodules inside it can be fetched
  recursively.
- Alternative: vendor only the few files actually referenced, plus the
  upstream LICENSE. Manageable size, but prone to drifting from upstream
  and requires manually maintaining the file list; use only if the
  submodule route turns out to be infeasible.
