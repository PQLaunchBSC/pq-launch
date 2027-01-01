# Security review pass 42 — permit_signer/permit_request residuals, web/app.mjs residuals

Scope: `tools/permit_signer.mjs`, `tools/permit_request.mjs`,
`web/app.mjs` (+ test fixtures in `tools/permit_api.test.mjs`,
`tools/frontend_core.test.mjs`, `tools/consumed_nonce_reader.test.mjs`,
`tools/launched_token_index.test.mjs`). Every finding reproduced
before fixing. No contract code changed.

## Signer / request findings fixed

1. **POLICY supply floor still 1 (pass-41 residual).** The page
   stopped asking for supply 1–2 in pass 41, but a direct API
   caller could still be issued a permit for supply 1 or 2, which
   can never launch (Launchpad floor 2, TokenFactory needs >= 2
   tokens for sale) — burning the launcher's live slot + daily
   budget. `POLICY.minTotalSupply` is now 3, and `validatePolicy`
   refuses an operator policy that lowers the floor below 3.
2. **Loosened name/symbol policy authorized over-byte-cap names.**
   `validateLaunchParams` capped code points only; the defaults
   (64/16) imply the on-chain byte caps (256/64) at worst-case
   UTF-8 width, but a loosened operator policy (validatePolicy
   allows 256/64 code points) accepted e.g. a 100-char CJK name
   (300 bytes) whose launch must revert. Byte caps now apply
   regardless of policy.
3. **Custom policy not threaded into `launchParamsHash`.**
   `issuePermit` validated under the operator policy, then
   `launchParamsHash(params)` re-validated against the defaults
   and refused a launchable 80-char name the policy allowed.
   `launchParamsHash(params, policy)` now takes the policy and
   `issuePermit` passes it.
4. **History record expiring at/before issuance accepted.**
   `checkIssuanceAllowed` treated `expiry <= issuedAt` as a spent
   permit; no issuance produces that shape (the log demands
   expiry > issuedAt), and a mangled expiry could hide a live
   permit. Now `invalid_history`, like other malformations.
5. **Throwing signer propagated its raw error.** An HSM/custody
   failure escaped `issuePermit` as an uncoded exception carrying
   internal detail an API layer might echo. Now `signer_error`
   with the original on `cause`; nothing logged, no slot burned.
6. **Log accepted duplicate-nonce and over-TTL entries.**
   `IssuanceLog.append` chained a second entry for the same
   (namespace, launcher, nonce) — only one such permit can ever
   launch — and entries expiring more than the maximum policy
   TTL (30d) after issuance, which would block the launcher's
   live slot for that span. Append refuses both;
   `isWellFormedEntry` enforces the TTL ceiling in snapshots.
7. **`verifyIssuanceLog` never-throws contract broken by
   getters/Proxies.** An entry with a throwing `seq` getter,
   options with a throwing getter, or a Proxy array threw raw
   instead of returning `{ ok: false }` (cf. pass 41
   `verifyPublicSnapshot`). Verification is now structurally
   guarded, and duplicate (namespace, launcher, nonce) pairs
   within the verified segment return `ok: false` (segment
   verification cannot see duplicates against earlier segments;
   the reconcile layers' own duplicate checks still cover the
   prefix case).

## Page findings fixed (`web/app.mjs`)

8. **Hung read RPC froze the page.** The action lock disables
   every button/input until the action settles, and wallet reads
   (`eth_call`, `eth_chainId`, `eth_accounts`, `eth_getCode`,
   `eth_getTransactionReceipt`) had no timeout — a hung wallet/RPC
   left the page dead until reload. Reads now time out after
   30s via `rpcRead`. Sends, account requests, and chain switches
   are deliberately not timed out: they wait on the user, and
   abandoning a send recreates the sent-but-untracked ambiguity.
9. **`fail()` strip set lagged the pass-27 invisible set.**
   U+061C (Arabic letter mark), U+2028/2029, U+2060–2064 and
   friends reorder/break the log line like U+202E but were not
   stripped from wallet/RPC error text. The full set is stripped
   now, and slicing happens before the regex scan so a megabyte
   error is not scanned whole. `simulate()` also caps the echoed
   RPC message before building its error.
10. **Non-bytes fetch chunk disabled the size cap.** A response
    reader yielding a non-Uint8Array chunk made the byte total
    NaN, silently bypassing `FETCH_MAX_BYTES` before `buf.set`
    threw. Chunk type is validated.
11. **Log truncation left a partial first line.** Slicing the
    bounded log at a fixed offset could leave half a line (or
    half a surrogate pair) reading as a complete record; the
    partial line is dropped.

## Assessed, no change

- Punctuation/emoji-only names validate in `validateLaunchParams`
  but `screenTokenName` refuses empty skeletons at the API layer;
  direct `issuePermit` is the trusted core, screening is the API's
  job (unchanged layering).
- Internal exotic spaces (NBSP, ideographic space) in names fold
  to the same skeleton as plain spaces, so duplicate/reserved
  screening already treats them identically.
- Non-monotonic `issuedAt` in the log (clock rollback) stays
  legal; the daily cap counts future-dated records (pass 12).
- Duplicate approve/vote sends after a pending tx: the page warns
  to wait for mining, a second vote can be an intentional
  additional lock, and unlike the single-use launch permit
  (pass 24 cache) nothing is burned beyond gas.
- `connect()` failure leaving a prior session recorded:
  `assertWallet` re-checks chain + account before every action.

## Tests

2 new off-chain cases (permit_request, permit_signer); fixtures
updated where they relied on the old behavior (supply-2 params
hash hand-computed for the decoder floor test; duplicate-nonce
log entries hand-chained for the reconcile verdicts, since append
now refuses them; one future-dated history fixture given a real
expiry). Forge 116/116 PASS (unchanged); off-chain 224 pass +
1 skipped / 225 (was 222 + 1 / 223); `node --check web/app.mjs`;
local anvil smoke passed.
