# Security review pass 41 — frontend_core residuals, issuance-log store residuals

Scope: `tools/frontend_core.mjs`, `tools/issuance_log_store.mjs`.
Every finding reproduced before fixing, except the append race
(§7), found by inspection; the non-race rotation case was
reproduced and already refused, and the fix is conservative.
No contract code changed.

## Frontend findings fixed

1. **Supply floor and name/symbol byte caps lagged the pass-38
   contract bounds.** `buildPermitRequest`, `deriveMetadataHash`,
   `decodePermitIssueResponse`, and `encodeLaunch` all accepted
   total supply 1–2, which can never launch: Launchpad refuses
   supply < 2 and TokenFactory requires >= 2 tokens for sale, and
   at supply 2 the for-sale share is at most 1 for any
   `tokensForSaleBps < 10000`. The page applied for a permit
   whose launch must revert, burning the rate-limit slot. All
   four now refuse supply below 3 (at this deployment's 8500 bps,
   supply 3 puts 2 on the curve). `encodeLaunch` also capped
   name/symbol by code points only, so a 100-emoji name (400
   bytes) passed the 256-character cap and built calldata over
   the contract's 256-byte cap; padded names the signer never
   issues launched a token the listing refuses to render. Byte
   caps and padding now refuse in the encoder.
2. **Fabricated quote: free tokens plus a full refund.**
   `validateQuoteBuy({effectiveIn: 0, grossOut: 100, netOut: 100,
   refund: bnbIn})` passed — the zero-output check covered
   positive input with zero tokens, not zero input with invented
   tokens. The page derived its min-out from the invented output.
   Zero effective input now refuses.
3. **Zero tx hash accepted.** `validateTxHash('0x00…00')` logged
   a phantom send and `validateTxReceipt(null, zeroHash)` read
   `pending` forever, wedging the permit-reuse guard (cf. zero
   fields, pass 40). Both refuse the zero hash.
4. **`decodeTakeoverProposal` decoded the nonexistent-proposal
   zero tuple.** Only the snapshot validator downstream caught
   it. Zero token/distributor/beneficiary/proposer, votingEnd,
   or totalSupply now refuse in the decoder.
5. **Raw-throw error paths and silent shapes.**
   `parseUnits` echoed input via `String(text)`, throwing a raw
   TypeError on a null-prototype / throwing-`toString` value;
   `decodePermitIssueResponse` did the same with
   `String(expected.metadataHash)`. `formatApiError` used
   `.every` over `reasons`, skipping holes, so a sparse array
   rendered a refusal reason that was never sent (`(, bad_name)`).
   `validateWalletAccounts` regex-checked an unbounded array and
   returned it by reference for the provider to mutate after
   validation; it is capped at 100 and returns a frozen copy.
   `selector()` hashed whitespace-padded, parenthesis-free, and
   lone-surrogate signatures silently (TextEncoder substitutes
   U+FFFD), returning a selector for a different signature than
   written. `applySlippageBps` / `takeoverBarMet` accepted
   amounts above uint256. Beneficiary classification silently
   ignored a zero-address known-system entry (the pinned system
   address simply missing from the block list), rendered
   lone-surrogate labels, and treated a zero current beneficiary
   — a malformed mandatory probe, since `creatorBeneficiary()`
   never returns zero — as "not current". All fail closed.

## Issuance-log store findings fixed

6. **Failed open mutated the log.** Torn-tail truncation ran
   before chain verification, so opening a log with a corrupt
   earlier line still truncated the tail, destroying it as
   evidence. With invalid UTF-8 in the body, the decoded
   replacement characters made `Buffer.byteLength(body)` longer
   than the body's byte offset, so the truncate retained torn
   bytes (or, with a shorter tail, extended the file). The body
   now verifies first; only a verified body — valid UTF-8 JSONL
   whose re-encoding round-trips exactly — is truncated to.
7. **Append could recreate a rotated-away log (race).** Persist
   stat-checked file identity, then opened `'a'`, which creates
   the file if a rotation landed between the check and the open.
   The empty file left behind would open as an empty log at the
   next restart, reusing seqs/nonces against already-released
   signatures. A tracked file now opens `'r+'` (never creates)
   and writes at the verified offset; only the first-ever
   append creates.
8. **Unwritable log opened fine and 503'd every issuance**
   (pass-26 class). A read-only log file, a missing log in a
   read-only directory, or a parent directory the process cannot
   open for the directory fsync all reported health ok at
   startup. Open now access-checks the file (or parent, when
   creating) for write and the parent for read+execute, and
   refuses with a clear error. Verified as a non-root user; the
   regression test skips when run as root, where permission bits
   do not bind.
9. **Snapshot never caught up after a directory-sync failure.**
   The pending entry joins the snapshot only once the directory
   sync lands (pass 36), but the sync was retried only on the
   next persist, so one transient fsync failure left the
   periodic publisher serving a snapshot missing the last entry
   indefinitely. `publishSnapshot` now retries the sync first;
   a still-failing sync publishes the durable prefix as before.
10. **`verifyPublicSnapshot` threw raw on hostile shapes.** A
    throwing getter / Proxy in the envelope or entries escaped
    instead of returning `{ok: false}`, breaking the contract
    mirrors rely on (cf. pass 33). It now returns
    `{ok: false, reason: 'malformed'}`. NUL bytes in the log or
    snapshot path likewise refuse cleanly instead of a raw
    `ERR_INVALID_ARG_VALUE` TypeError.

Assessed, no change: `encodeBuy(0)` / zero sell min-out (explicit
caller choice; the page derives min-out via `slippageMinOut`,
which refuses zero for a positive quote); `parseWalletChainId`
leading zeros (same value to every reader, cf. pass 34);
token-list nonce/blockNumber 0 (the index allows them, nonce 0
stays decodable per pass 23 — a stricter page would reject the
whole listing); `collectTokenPages` with a caller-chosen huge
`maxTokens` (the caller's own render cap); zero
`beneficiaryToken`/pair-token probe results in classification
(unrecognized-contract warning path, pass 39 design — mandatory
registry reads still fail closed); `short()` echoing bidi
characters into error messages (the page's `fail()` strips them,
pass 35); stat/read TOCTOU at log open (a local writer to the log
directory can already destroy the log, which fails closed; the
FIFO-swap hang needs that same write access during the startup
window). Residual noted for a later pass: signer `POLICY`
`minTotalSupply` is still 1, so a direct API caller can be issued
an unlaunchable supply-1/2 permit and burn their own slot; the
page no longer asks for one.

## Tests

4 new off-chain cases (2 frontend_core, 2 issuance_log_store; one
existing encodeLaunch fixture's supply raised from 1 to a
launchable value so each throws-case tests its own field). The
permission-bits case skips under root and was verified passing
as a non-root user. Forge **116/116 PASS** (unchanged, no
contract code touched); off-chain **222 pass + 1 skipped / 223**
(was 219); `node --check web/app.mjs`; local anvil smoke passed
(`consumePermit` ok, replay reverts `NonceAlreadyUsed`).

## Not done

Hosting choice (incl. proxy rate limits + headers) and production
key ceremony remain CC decisions; page not yet live-wallet tested;
no production token issued, no money spent, nothing deployed to
mainnet; pass 40–41 await GitHub sync (PLAN.md mainnet platform
address still uncommitted locally and excluded).
