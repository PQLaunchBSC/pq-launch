# Launchpad Core Design Draft (2026-12-27, historical)

> **Superseded status (pass 38, 2027-01-01):** this draft is kept as
> the design record only. The decisions it lists as open were made
> (Flap-style economics, open application + rate limits, LP to the
> burn address), the full stack is implemented, and it is deployed on
> Chapel testnet with a test launch recorded in
> `deployments/chapel.json`. Nothing is deployed to mainnet and no
> production token has been issued. For current state read
> `README.md` and `PROGRESS.md`, not the status lines below.
> Route B (chosen by CC): pure-contract ML-DSA-65 verification end to
> end, no dependency on the BEP-736 precompile.

## Building blocks already in place
- `LaunchPermit.consumePermit(authorityPk, permit, signature)`: a
  one-time permit whose digest binds DOMAIN + chainId + contract
  address + launcher + launchParamsHash + nonce + expiry; only the
  launcher may consume it; failure does not burn the nonce.
  `launchParamsHash = hashLaunchParams(name, symbol, totalSupply, creator, metadataHash)`.
- Measured cost: one consumePermit transaction is ~1.37M gas (dominated
  by the EIP-7623 floor) — fine for "verify once per launch", not for
  verifying every transaction.

## The gap: permit consumption and minting must be atomically bound
Today `consumePermit` only burns the permit; it does not mint, and it is
an independent external call. If the launchpad mints separately, there
is a window where "the permit is burned but minting failed / params were
front-run and changed". Design requirements:

1. **Single atomic transaction**: `Launchpad.launch(authorityPk, params, permit, signature)`
   does, in one transaction and in order: check
   `hashLaunchParams(params) == permit.launchParamsHash` and
   `params.creator == permit.launcher == msg.sender` → call
   `LaunchPermit.consumePermit(...)` → deploy the token and mint
   `params.totalSupply` to the creator (or per whatever allocation rule
   is decided later). A revert at any step rolls back the whole
   transaction and the nonce is not burned.
2. **Params cannot be swapped**: name/symbol/totalSupply/creator/
   metadataHash all go into the permit hash, so after receiving the
   signature the launcher cannot change the supply or the recipient.
3. **Minimal token contract**: standard BEP-20/ERC-20, no owner minting,
   no pausing, no blacklist, full supply minted once at construction.
   Whether to renounce / lock liquidity is part of the issuance-model
   decision for CC; this draft does not preset it.
4. **No duplicate launches**: beyond nonce replay protection, Launchpad
   records `launchParamsHash -> token`; the same param set can launch
   only once (preventing the same permit params from being re-launched
   under a fresh nonce; whether same-name tokens with different params
   are allowed is a product rule — on chain, the hash is authoritative).
5. **Event**: `Launched(token, creator, launchParamsHash, nonce)`,
   aligned with `PermitConsumed`, so indexers and the public can verify
   that "every token has an ML-DSA permit".

## Decisions needed from CC (before implementation)
- Issuance model: permit-gated (platform-issued) or permissionless
  pay-to-launch (and if so, who signs the permits)?
- Token allocation: all to the creator / a reserve for the liquidity
  pool / a platform fee cut?
- Whether to create a pool (PancakeSwap) and for how long liquidity is
  locked; how the metadata behind metadataHash is hosted.
- Authority key custody: generation and storage of the ML-DSA-65
  private key (today there is only a public test seed; no real
  authority key has been generated, let alone pinned on chain).

## Security notes
- The verifier is an unaudited upstream implementation (see NOTICE.md);
  before mainnet it needs an audit or at least an independent review of
  KAT/ACVP coverage and the F1600 helper codehash pinning logic.
- LaunchPermit's authorityPkHash is immutable once deployed; rotating
  the authority key means redeploying, and old permits invalidate
  automatically because they bind the contract address. This is
  intended behavior.

## 2026-12-27 09:30 — Prototype landed, and one interface gap fixed

- Gap found: `consumePermit` requires `msg.sender == launcher`, but
  when Launchpad relays the call, msg.sender is the Launchpad contract,
  so atomic launch would always revert under the original interface.
- Fix: `LaunchPermit` gained a one-time `consumer` registration (only
  the deployer may set it; once set it cannot be changed or cleared;
  `setConsumer` + `ConsumerSet` event). The consumer must be either the
  launcher or the registered consumer; arbitrary contracts still cannot
  burn someone else's permit.
- New `src/Launchpad.sol` prototype: `launch()` checks in a single
  transaction that creator == launcher == msg.sender, that the params
  hash matches the permit, and that the same params have not launched
  before (tokenOf record + transient sentinel against factory
  reentrancy); it burns the permit first, then calls the
  `ITokenFactory.createToken(params)` interface. A revert at any step
  rolls back everything and the nonce is not burned. Token allocation /
  pool creation / platform fees still await CC's decision; the factory
  interface is the seam left for that, with no rules preset.
- Verification: new `test/Launchpad.t.sol` (9 cases). This round, the
  vendor code triggered an execution-risk block, so `forge test` was
  not run; instead, our own code was compiled with standalone solc
  0.8.30 (cancun) plus a local anvil scenario harness, 8/8 passing, and
  the test file passed a compile check against a minimal forge-std
  stub. The full forge suite is to be re-run once the vendor execution
  issue is resolved.
