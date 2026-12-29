# Security review pass 12 — frontend rendering + permit signer edges

Date: 2026-12-29 22:00 CST. Scope: `web/app.mjs` rendering/launch flow,
`tools/frontend_core.mjs` (`buildPermitRequest`, `decodeTokenListResponse`),
`tools/permit_signer.mjs` signature handling, `tools/permit_request.mjs`
rate-limit window. Every finding reproduced before fixing.

## Findings fixed

1. **Launch flow could never succeed (zero metadataHash).** The page sent
   `metadataHash: 0x00…00`; the signer rejects zero (metadata must be pinned
   before signing), so every launch would fail at the API once hosted.
   Fix: `deriveMetadataHash` in frontend_core — keccak256 of the canonical,
   domain-tagged launch description — used by the page until hosted metadata
   exists; `buildPermitRequest` now also rejects zero locally so the failure
   surfaces in the page, not after a rate-limited API call.
2. **Daily cap reset by clock rollback.** `checkIssuanceAllowed` counted only
   records with `issuedAt <= now`; future-dated history (clock moved back,
   restored backup) was invisible to the cap. Fix: drop the upper bound —
   future-dated records count conservatively.
3. **Short signature burned the launcher's slot.** `issuePermit` accepted any
   non-empty hex signature and logged it before returning; a buggy signer
   returning e.g. 64 bytes would consume the 1-live slot + daily budget on a
   permit that can never verify on chain. Fix: require exactly 3,309 bytes
   (ML-DSA-65) before appending to the log; test fake signers updated to
   ML-DSA-sized stand-ins.
4. **Token-list render DoS / display spoofing.** `decodeTokenListResponse`
   accepted unbounded entry count and unbounded name/symbol including bidi
   overrides and newlines (fake log lines, visual address reordering).
   Rendering itself was already textContent-only (no innerHTML anywhere in
   web/ — re-checked). Fix: cap 5,000 entries, name ≤256 / symbol ≤64 chars
   (mirroring the index), reject control/zero-width/bidi characters.

## Assessed, no change

- All page rendering uses `textContent` / `createElement`; no `innerHTML`,
  `document.write`, or `eval` in `web/` or frontend_core.
- Takeover vote/withdraw/execute reload proposal state before sending and
  check recorded side + allowance; demo buy/sell targets are config-pinned.
- Policy overrides in `issuePermit` remain trusted operator config.

## Tests

3 new cases (metadata derivation + zero rejection, future-dated cap,
short-signature rejection) plus token-list cap assertions. Off-chain suite
**105/105 PASS** (was 102), isolated copy of `tools/`+`web/`+`deployments/`;
`node --check web/app.mjs`. No contract code changed; forge results stand
(112/112 at pass 10).

## Not done

Permit API hosting (incl. proxy per-IP rate limits), authority key ceremony
with CC, Chapel stack still pre-pass-3..7 bytecode, page not yet live-wallet
tested, nothing deployed, no token issued, no money spent. Pass 9 + 10 + 11
+ this round await GitHub sync; PLAN.md's mainnet platform address still
uncommitted locally.
