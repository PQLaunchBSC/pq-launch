# NOTICE — Third-Party Code and Unaudited Disclaimer

## This repository's own code
`src/`, `test/`, `script/`, `tools/`, and `docs/` are pq-bsc's own code
(MIT; see the SPDX header in each file).

## Upstream verifier (vendor-verity/, git submodule)
- Source: ZKNoxHQ's ETHDILITHIUM / ZKNOX ML-DSA verifier implementation,
  https://github.com/ZKNoxHQ/ETHDILITHIUM, pinned as the `vendor-verity`
  submodule at commit `62886bc9dfc7dea9e0ae3a87039dd2f006a1f291`
  (2026-12-23). The URL and commit were read from the local checkout's own
  git metadata on 2026-12-27, not from memory; its only local modification
  is `foundry.lock`, which is not part of the pin.
  (ML-DSA-44/65/87). This project actually references
  `vendor-verity/src/ZKNOX_dilithium65.sol` (deployment / end-to-end
  tests) and `vendor-verity/src/ZKNOX_mldsa_wire.sol` (wire-key
  evaluation tests), plus its
  `lib/forge-std`, `lib/InterfaceVerifier`, and JS signing dependencies
  (@noble/post-quantum, etc.).
- License: MIT, Copyright (c) 2025 ZKNoxHQ. If the public repository
  redistributes any of this code in any form, that copyright and license
  notice (the full upstream `LICENSE`) must be retained.
- **Unaudited**: the upstream README states "experimental work, not
  audited: DO NOT USE IN PRODUCTION, LOSS OF FUND WILL OCCUR". This
  project carries the same disclaimer: the current code is for
  technical validation and public development only; **no production
  token has been issued and nothing has been deployed to mainnet**
  (Chapel testnet deployment + test token only). Mainnet deployment
  and token issuance require CC's approval and a separate audit
  assessment.

## How the public repository references it (done 2026-12-27)
- `vendor-verity/` is a git submodule pinned to the commit above, rather
  than a vendored copy of the ~161M tree: small size, verifiable source
  and version, clear license attribution, controlled upstream updates.
  Clone with `git clone --recurse-submodules` (the upstream repo itself
  has nested submodules: forge-std, InterfaceVerifier, sstore2).
- `vendor-ethdilithium/` is a second local checkout of the same upstream
  repo at a different commit (`b2d4b15c86ffb8b2834c0748394d1abcc560a7c0`);
  nothing in `src/`, `test/`, `script/`, `tools/`, or `foundry.toml`
  references it, so it stays gitignored and unpinned.
- Still to verify on a clean machine/CI: that a fresh
  `git clone --recurse-submodules` of this repo fetches the nested
  submodules and builds (`forge test`) with no other local state. That
  check needs network access to GitHub and has not been run yet.
