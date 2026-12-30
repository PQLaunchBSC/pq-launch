# Security review pass 15 — takeover UI flow edges + reader daemon provider handling re-check

Scope: `web/app.mjs`, `tools/frontend_core.mjs` (RevenueTakeover
propose/vote/withdraw/execute flow), `tools/reader_daemon.mjs`,
`tools/consumed_nonce_reader.mjs`, `tools/launched_token_index.mjs`
(provider handling residuals after pass 11). Date: 2026-12-30. No
contract code changed. Every finding below was reproduced against
the pre-fix code before fixing. Local anvil smoke re-run this round
(see Tests).

## Findings fixed

1. **Takeover actions were not gated on proposal status.** Voting
   on a closed proposal sent the ERC-20 `approve()` first and only
   then reverted in `vote()`, leaving a live allowance (and gas
   spent) behind; withdraw during voting or with nothing locked,
   and execute during the 48h timelock (`passed()` is already true
   then, and that was the only check), likewise sent
   guaranteed-revert transactions. Fix: `assertTakeoverAction` in
   `frontend_core.mjs` (vote requires `Voting`, withdraw requires
   voting over + a nonzero lock, execute requires `Executable`),
   checked in the page before any wallet request; vote also checks
   the token balance before approving. Propose/vote/withdraw/
   execute additionally preflight with `eth_call` (`simulate`) so
   cooldown/unknown-token/side-switch reverts cost nothing.
2. **Takeover snapshot had no cross-field validation.** The page
   rendered and acted on `proposals(id)` + `status(id)` +
   `forVotesNeeded(id)` + `lockedOf(...)` answers verbatim — the
   takeover analogue of pass 14's unchecked quotes: a wrong-chain /
   compromised RPC could show the bar "met" with `needed = 0`
   (`takeoverBarMet(0,0,0)` was true) or point the vote flow's
   `approve()` at a token that is not the proposal's. Fix:
   `validateTakeoverSnapshot` mirrors RevenueTakeover exactly
   (nonzero/distinct addresses, positive `votingEnd`/supply,
   tallies within supply, `needed == ceil(35% of supply)`, lock
   within tallies, `executed` <=> status `Executed`,
   Timelock/Executable/Expired/Executed imply bar met, Failed
   implies not) and the page refuses to render or act on an
   inconsistent snapshot. `takeoverBarMet` now rejects a zero
   `forVotesNeeded`. `encodeTakeoverPropose` also rejects zero /
   self beneficiary up front instead of encoding a doomed tx.
3. **Only the clicked button was disabled while an action ran.**
   Vote FOR + Vote AGAINST, Withdraw + Execute, or Buy + Sell could
   race two wallet transactions against the same state; the loser
   reverts on chain at the user's gas cost. Fix: all action buttons
   serialize behind one in-flight guard.
4. **Oversized returndata was fully decoded before the length
   check.** `decodeWords` hex-converted the whole answer (16 MB
   measured ~0.8 s) before rejecting it, and `decodeAbiString`
   regex/lowercased unbounded metadata returns before its byte cap.
   Fix: exact/max length checks on the hex string first.
5. **Malformed logs in the halving overlap wedged the reader and
   pre-empted the disagreement alarm.** Logs above `scannedTo`
   (not yet scanned, not cross-provider agreed) were strict-decoded
   from the primary's copy before being skipped, so a fabricated
   malformed overlap log killed every poll with `decode_error`
   before the scan ever reached the block where agreement would
   have judged it. Fix: overlap logs are skipped before decoding
   (out-of-range logs still fail immediately); they are decoded
   only once the scan actually covers them.
6. **Provider quantity spelling caused false disagreements.**
   Cross-provider log comparison byte-compared raw `blockNumber` /
   `logIndex`, so `"0x010"` vs `"0x10"` (or a JSON number) read as
   `provider_log_disagreement` and paused issuance. Fix: canonical
   form compares quantities by value.
7. **A hung provider wedged the daemon forever; chain identity was
   verified only once.** Injected RPC functions had no daemon-level
   timeout, so one never-resolving call stuck the in-flight poll
   permanently — freshness closed, but the daemon could never
   recover even after the provider returned. And `eth_chainId` was
   checked only on the first poll, so an endpoint repointed to
   another chain afterwards was never rechecked (with a single
   provider, every later check is self-consistent on the wrong
   chain). Fix: every provider call is time-bounded (`rpcTimeoutMs`,
   default 30 s; timeouts do not trigger getLogs range halving),
   and chain identity is re-verified every poll.
8. **JSON-RPC client buffered unbounded responses and propagated
   unbounded provider error text.** `res.json()` had no size cap
   (the strict decoders run only after a full parse), redirects
   were followed with the request body, and a 1 MB provider error
   message landed verbatim in logs/status. Fix: streamed 32 MiB
   cap with strict UTF-8, `redirect: 'error'`, envelope shape
   checked, error message capped at 500 chars (non-string messages
   never stringified).
9. **Reader bookkeeping residuals.** `pendingAlerts` grew by one
   per poll for the same undelivered mid-poll alarm (now counts
   distinct undelivered keys; `lastAlertError` clears on success),
   and state-file load accepted duplicate launched
   `(creator, nonce)` events (token/params duplicates were already
   caught downstream; creator+nonce slipped through to reconcile).
   Both fixed; load now rejects all three duplicate classes as
   `invalid_state`.

## Assessed, no change

- Unknown proposal id: `status()`/`forVotesNeeded()` revert
  `UnknownProposal`, so load fails before rendering or approving;
  snapshot validation (2) also catches a fabricated zero proposal.
- `votingEnd` is not compared against the local clock: chain time
  is authoritative via `status()`, and local clock skew would
  false-block legitimate actions. Sequential snapshot reads can
  straddle a block boundary and transiently fail validation (2) —
  fail-closed with a reload prompt is the intended trade.
- Sell flow still approves before a balance check (same shape as
  finding 1's vote path, outside this round's takeover scope);
  candidate for the next frontend pass.
- Single-provider omission remains the recorded trust assumption
  (pass 11). A lagging provider drags the finalized head to the
  minimum and can pause issuance via `checkpoint_ahead` —
  fail-closed liveness trade, unchanged. Intermediate block hashes
  (checkpoint/event placement) are read from the primary only;
  with multiple providers the log sets including block hashes must
  agree and the finalized head is anchored, so the residual is a
  provider set consistently wrong together (pass 11 boundary).
- `eth_getLogs` halving still triggers on generic RPC errors
  (range-cap errors have no standard code; distinguishing a 429
  reliably across providers is not possible from the message), and
  `rangeSize` still never recovers after halving (pass 11,
  performance only). A missing `jsonrpc` field in responses is
  tolerated (some providers omit it); a wrong value is rejected.

## Tests

7 new cases (takeover snapshot validation, action gating, page
wiring; overlap-log disagreement alarm, quantity spelling + chain
recheck + hung-provider timeout/recovery, JSON-RPC body/error caps,
state duplicate creator+nonce) and 1 updated (JSON-RPC envelope
test now uses real `Response` objects). Off-chain suite
**121/121 PASS** (was 114), run directly in the repo (tests use
temp dirs; `git status` verified clean of test pollution);
`node --check web/app.mjs`. Local smoke: `bash tools/anvil_smoke.sh`
passed unchanged (local anvil only, public test seed:
consumePermit status 0x1, replay reverts `NonceAlreadyUsed`,
"SMOKE OK"; deploy gas total 14,941,973, consume gas 1,366,530).
No contract code changed, forge not re-run (112/112 at pass 13).

## Not done

Permit API hosting (incl. proxy per-IP rate limits), authority key
ceremony with CC, Chapel stack still pre-pass-3..7 bytecode, page
not yet live-wallet tested, nothing deployed, no token issued, no
money spent. Pass 9–15 await GitHub sync; PLAN.md's mainnet
platform address still uncommitted locally. Residual policy items
unchanged and still CC's call: permit-request ownership proof
(slot-burning) and repeated-failed-proposal takeover delay.
