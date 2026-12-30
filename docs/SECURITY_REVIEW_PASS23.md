# Security review pass 23 — frontend_core encoder residuals + reader/API cross-checks

Scope: `tools/frontend_core.mjs`, `tools/permit_api.mjs`,
`tools/consumed_nonce_reader.mjs`, `tools/launched_token_index.mjs`,
`tools/reader_daemon.mjs` (quantity parsing only). Date: 2026-12-30.
No contract code changed. Every finding reproduced before fixing.
The theme: each layer had grown its own idea of a valid field width
or a valid nonce, and the layers disagreed.

## 1. A consumed nonce-0 permit bricked issuance forever

Signer nonces start at 1, but `LaunchPermit` accepts any uint256
nonce carrying a valid authority signature. A nonce-0 consumption
(compromised key, or a permit signed outside the signer) is real
chain state: the reader decodes it, reconciliation raises the
unmatched-consumption alarm, and `getConsumed()` serves the
`...:0` key. `permit_api.mjs` then rejected that key's *format*
(its regex required a non-zero nonce) as malformed provider output,
so every `POST /permits` returned 503 `upstream_unavailable`
forever — one consumed permit permanently disabling issuance,
with no operator action able to clear it short of resetting
reader state (which would also drop the alarm history).

The key can never match a live signer permit (nonces start at 1),
so accepting it frees no slot. The consumed-key regex now allows
nonce 0 and caps the width at 78 digits (uint256). The mirror
checks were added where nonce 0 means "not from the signer":
`decodePermitIssueResponse` and `encodeLaunch` now refuse it,
while the launched-token paths keep accepting it (a launched
nonce-0 token exists and must stay listed/screened).

## 2. Field-width caps existed in one layer, not the others

Pass 17 capped decimal widths in the reader *state loader*
(nonce/expiry ≤ 78 digits, block/logIndex ≤ 20) because
`BigInt()` on a megabyte of digits is a CPU sink. The same
values entered other layers uncapped:

- `buildLaunchedIndex` sorted events with `BigInt(blockNumber)`
  on unbounded strings; `reconcileLaunchedEvents` /
  `reconcileConsumedEvents` accepted unbounded nonces into keys
  and alert payloads, and reconcile accepted a non-string
  `expiry` outright.
- Both log decoders' `toBigInt` and the daemon's
  `parseQuantity` / canonical-log comparison parsed unbounded
  RPC hex quantities (inside the 32 MiB response cap, still a
  parsing sink; an oversized `logIndex` also persisted into
  state the loader then refused on restart).
- The frontend token-list decoder capped name/symbol but not
  `nonce`/`blockNumber`: one entry could carry a megabyte of
  digits into the DOM, defeating the pass-12/18 render bound.
  Leading-zero spellings the index never produces were accepted.
- `decodePermitIssueResponse` converted unbounded decimal
  strings with `BigInt()` (inside the page's 4 MiB fetch cap)
  and accepted values above uint256, which then failed later
  inside `encodeLaunch` with a misleading error. Signature and
  authority-pk hex were fully decoded before their length check.
- `parseWalletChainId` parsed before range-checking;
  `parseUnits` had no input-length bound.

All now enforce the same widths before conversion: nonce/expiry
≤ 78 canonical decimal digits, blockNumber/logIndex ≤ 20, RPC
quantities ≤ 66 hex chars, permit-response decimals ≤ uint256,
exact hex lengths for signature/authority-pk checked before
decoding.

`GET /tokens` also now enforces the frontend decoder's exact
shape (canonical widths, no control/invisible characters in
name/symbol): serving entries the page rejects wholesale turned
a malformed index into a silently broken listing instead of the
diagnosable 503 every other malformed shape gets. The screening
path deliberately does *not* reject such names — skeleton
normalization already folds them, and 503-ing issuance over an
existing token would repeat finding 1's mistake.

## 3. `encodeLaunch` built guaranteed-revert calldata

The decoders pinned the 38,112-byte authority pk, the 3,309-byte
signature, creator == launcher, non-zero hashes, and positive
supply; the encoder checked only non-empty pk/signature and
non-empty name/symbol. A 4-byte pk, 4-byte signature, zero
supply, creator ≠ launcher, zero metadata/params hashes, nonce
0, and expiry 1 all encoded happily. In the page this is caught
by the `simulate()` preflight — unless the wallet RPC answers
the simulation with fake success, in which case the user pays
gas for a revert the page could have refused locally (the same
reasoning as the pass-15 takeover encoder guards).

`encodeLaunch` now pins exact pk/signature sizes (hex length
checked before decoding), name ≤ 256 / symbol ≤ 64 characters
(the launched-index caps — a longer pair could not be indexed
or listed after launching), positive supply, creator ==
launcher and non-zero, non-zero metadata/params hashes, nonce
≥ 1, expiry > 0. The layout test now uses the real blob sizes.

## Assessed, no change

- Name/symbol length caps differ by layer on purpose (issuance
  64/16, index/listing 256/64, metadata read 1024/256 bytes):
  stricter at issuance, tolerant when reading chain state, so a
  token launched under a future looser policy stays screenable.
- `collectTokenPages` cross-page duplicate/count-drift checks
  and the API's page-only validation remain consistent.
- Expiry far in the future in a permit response: the signature
  binds it, so a tampered expiry fails simulation/on chain; a
  signer that signs it is the compromise case, already alarmed
  via reconciliation if consumed unmatched.

## Tests

4 new cases (frontend widths + nonce 0, API nonce-0/tokens
shape, both reader cores' widths). Off-chain suite **150/150
PASS** (was 146). `node --check web/app.mjs`; local anvil smoke
passed unchanged. No contract code changed, forge results stand
(113/113).

## Not done

Hosting choice (VPS/domain, proxy rate limits + security
headers, snapshot target) and the production key ceremony
remain CC decisions; no process running anywhere, page not yet
live-wallet tested, no token issued, no money spent, nothing
deployed to mainnet.
