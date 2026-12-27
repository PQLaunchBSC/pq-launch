# Permit Issuance Design (item 2, started 2026-12-27)

Status: design + key-free request validation + signer core + name
screening implemented (`tools/permit_request.mjs`, `tools/permit_signer.mjs`,
`tools/name_screening.mjs`). CC decided the issuance model 2026-12-27:
open application + rate limits (24h TTL, max 1 live permit per address,
max 3 per address per day); paid issuance may come later.
No real authority key has been generated, nothing signs production
permits, nothing is deployed.
Decisions marked **[CC]** need CC's call before the signer is built.

## What a permit is, and what issuance must guarantee

`LaunchPermit` pins `keccak256(authorityPk)` on chain; a permit is an
ML-DSA-65 signature over a digest binding chainId + contract + launcher
+ launchParamsHash + nonce + expiry. On chain, enforcement is only:
signature valid, not expired, (launcher, nonce) unused, caller is the
launcher or the registered Launchpad. Everything else — who may get a
permit, how often, with what parameters — is issuance policy and lives
off chain, where it can change without a redeploy. The flip side:
**whoever holds the authority secret key can authorize any launch.**
Key custody is therefore the whole security model of the gate; the
contracts cannot distinguish a legitimate signature from a stolen-key
signature.

## Key custody options

The secret is a 32-byte ML-DSA-65 seed (keygen is deterministic from
it). Options, weakest to strongest:

1. **Hot key on the signer server** (seed in a secrets manager / env).
   Simplest, fully automatable; a server compromise = unlimited forged
   permits until redeploy with a new pin. Only acceptable if issuance
   is meant to be permissionless-but-rate-limited anyway.
2. **Offline seed + manual/batch signing** (air-gapped machine or
   hardware wallet-style flow; requests queued, signed in batches).
   Strong custody, but launches wait for a human/batch window — kills
   the instant-launch UX meme launchpads live on.
3. **Threshold / split custody**: seed split via Shamir secret sharing
   (e.g. 2-of-3 across CC + two offline locations) for recovery, with
   one operational copy on the signer. Protects against loss, not
   against signer compromise.
4. **HSM/KMS**: as of 2026, mainstream cloud KMS/HSM support for ML-DSA
   signing is still limited/emerging; do not assume it exists — verify
   per provider before designing around it. **[verify when building]**

Rotation reality (already in LAUNCHPAD_DESIGN.md): `authorityPkHash` is
immutable; rotating means redeploying LaunchPermit + Launchpad +
TokenFactory wiring, and all outstanding permits die with the old
contract address binding. There is no on-chain revocation list, so
short permit TTL (below) is the revocation mechanism.

Recommendation to CC: option 1 or 3 for launch velocity, with the seed
generated offline, backed up split (Shamir 2-of-3), and the signer
treated as compromisable — meaning issuance policy (below) plus public
issuance logging are what bound the damage, and a redeploy runbook is
written before mainnet. **[CC]**

## Issuance rules (implemented in tools/permit_request.mjs)

Defaults are proposals, not contract presets. **[CC to confirm values]**

- Permit TTL 24h from issuance (short bearer window; no revocation).
- At most one live (unexpired, unconsumed) permit per launcher.
- At most 3 permits per launcher per rolling 24h (consumed ones count).
- Nonces strictly increase per launcher, never reused.
- Params validated exactly as hashed: name ≤ 64 chars, symbol ≤ 16,
  no leading/trailing whitespace, no control/invisible/bidi characters
  (impersonation floor — not a trademark review), totalSupply within
  1..1e30 (the BondingCurve cap), creator == launcher (Launchpad
  enforces it on chain; signing anything else issues a dead permit),
  metadataHash non-zero (metadata pinned before signing, so what was
  reviewed is what launches).

Still open, not in the validator:

- **Who may request** **[CC]**: open to anyone (rate limits only),
  allowlist, or pay-to-launch (fee / stake / hold platform token)?
  This is the issuance-model decision from LAUNCHPAD_DESIGN.md; the
  validator is agnostic to it.
- **Sybil resistance**: per-address limits are weak against fresh
  addresses. Real anti-spam needs a cost (fee/stake) or identity
  (allowlist/social proof). Rate limits alone only stop accidents.
- **Name/symbol screening** (implemented 2026-12-27,
  `tools/name_screening.mjs`): skeleton normalization (case, accents,
  spacing/punctuation, leetspeak) then exact reserved-identity matches
  (platform + Binance/BNB Chain/PancakeSwap/major assets & stablecoins),
  protected-brand containment in the name, and duplicate normalized
  (name, symbol) pairs vs the launched-token index the API supplies.
  Same name alone or same symbol alone is allowed. Cyrillic/Greek
  homoglyph folding is a known gap, to add if abuse appears.
- **Metadata review**: metadataHash pins content, but who checks the
  content (image/links) before signing, and where is it hosted so the
  hash stays resolvable?

## Signer core (built 2026-12-27; service wiring still pending CC)

`tools/permit_signer.mjs` implements the signer core with signing as an
injected function, so no key material exists in the module and tests run
with a fake signer:

- **Never signs a caller-supplied digest.** The digest is recomputed
  from validated params + chainId + LaunchPermit address, mirroring
  `hashLaunchParams` / `permitDigest` word for word (cross-checked
  against Foundry `cast abi-encode` + `cast keccak` fixed vectors).
  A request carrying its own digest/signature/nonce/expiry is rejected.
  Digest recomputation uses a dependency-free pure-JS keccak-256
  (`tools/keccak.mjs`, known-answer tested incl. multi-block input);
  Node's crypto sha3-256 would give wrong hashes (different padding).
- **Hash-chained public issuance log.** Every issued permit is appended
  (seq, chainId, permitAddress, issuedAt, launcher, nonce, expiry,
  params hash, digest — never the signature) before the signature is
  returned; entries are namespaced by (chainId, permitAddress) inside
  the entry hash, because rotation redeploys LaunchPermit and nonces
  restart at 1 on the new contract (live-permit slot and nonce
  sequence are per deployment; the rolling daily cap still counts
  across deployments so rotation cannot reset the anti-spam budget); each entry hashes
  the previous entry's hash, so rewriting history is detectable
  (`verifyIssuanceLog`). A forged-permit launch from a compromised key
  then shows up as a launch with no matching log entry. The production
  persistence layer must durably write (and publish) the entry before
  releasing the signature — the core appends first, but only the caller
  can make that append durable.
- **Policy history comes from the log itself**, merged with consumed
  namespaced `consumedKey(chainId, permitAddress, launcher, nonce)`
  keys read from on-chain `PermitConsumed` events, so
  a stale external history cannot slip a second live permit through.
  Signer failure logs nothing and burns no nonce.

Request API skeleton landed 2026-12-27 (`tools/permit_api.mjs`,
framework-free, key-free): `POST /permits` runs name screening
(reserved/brand/duplicate against the injected launched-token index)
before validation + rate limits + signing, rejects unknown body
fields, and refuses issuance with 503 if the consumed-nonce or
launched-index providers fail (fail-closed, never guess chain state);
`GET /permits/log` serves the public hash-chained log (no signatures),
`GET /health` reports namespace + log validity. Signer, log, consumed
set, launched index, and clock are all injected; a thin server adapter
still has to parse JSON and terminate HTTP.

Still to build around it, after CC's calls: metadata review/hosting,
the real ML-DSA-65 signer process under
the chosen custody, log persistence + publication, and the on-chain
consumed-nonce reader daemon (pure core implemented key-free in
`tools/consumed_nonce_reader.mjs`, 2026-12-27; specified in
`docs/CONSUMED_NONCE_READER.md`: finalized-event scanning
with reorg-safe checkpoints, fail-closed issuance pause when the
reader is stale, and reconciliation of every `PermitConsumed` event
against the issuance log as the primary key-compromise alarm).

## Not done / not decided

- No authority key generated; test seed remains public and test-only.
- Issuance model, screening policy, custody option, and policy values
  above all await CC. **[CC]**
- Signer service, request API, metadata hosting: after CC's calls.
  The redeploy/rotation runbook is drafted key-free in
  `docs/ROTATION_RUNBOOK.md` (2026-12-27); signer log namespacing by
  (chainId, permitAddress) landed 2026-12-27 (pre-namespacing log
  entries are rejected by `verifyIssuanceLog`, not reinterpreted —
  no production log exists yet).
