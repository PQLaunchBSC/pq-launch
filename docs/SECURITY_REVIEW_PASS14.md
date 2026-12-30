# Security review pass 14 — frontend wallet/RPC responses + issuance-log file handling

Scope: `web/app.mjs`, `tools/frontend_core.mjs` (wallet/quote response
handling), `tools/issuance_log_store.mjs` (persist failure paths).
Date: 2026-12-30. No contract code changed.

## Findings fixed

1. **A failed persist wedged every later issuance until restart.**
   If `persist(entry)` threw (disk full), the entry stayed in memory
   unpersisted; the next issuance appended seq+1 and called
   `persist(seq+1)`, which refused anything but the exact next entry
   — so every subsequent permit 503'd even after the disk recovered.
   Fix: `persist` now flushes the unpersisted backlog in order before
   the target entry (backlog signatures were withheld, so publishing
   their log lines is safe), and re-persisting an already-durable
   entry is an idempotent no-op instead of an error/duplicate.
   Divergent entries (wrong hash, unknown seq) are still refused.
2. **Partial append could brick the log.** A write/fsync failure
   mid-append left partial bytes; the next append concatenated onto
   them, producing a newline-terminated unparseable line that
   `open()` treats as corruption — permanent refusal to start.
   Fix: on write/fsync error the file is truncated back to its
   pre-append size and fsynced (best effort) before rethrowing.
3. **Directory-fsync failure invited a duplicate append.** The entry
   was durable in the file but `persistedSeq` was only incremented
   after `fsyncDir`, so a retry appended the same entry twice.
   Fix: the entry counts as persisted once the file fsync lands; a
   failed dir sync is remembered and retried before the next append
   or on idempotent re-persist, while still throwing so the caller
   withholds that signature.
4. **Wallet responses were trusted verbatim.** `eth_requestAccounts` /
   `eth_accounts` results were used unchecked (non-string account
   crashed on `.toLowerCase`), `eth_chainId` went through `Number()`
   (garbage → NaN comparisons), a resolved
   `wallet_switchEthereumChain` was taken as proof without re-reading
   chain/account, and the `eth_sendTransaction` return was logged as
   a sent tx whatever it was. Fix: strict validators in
   `frontend_core.mjs` (`parseWalletChainId`,
   `validateWalletAccounts`, `validateTxHash` — the last warns the tx
   may still have been sent), and `connect()` re-verifies chain +
   account after a switch before recording the session.
5. **Quote answers had no consistency check.** Min-out is derived
   from the quote, so a wrong-chain/compromised RPC returning
   `netOut ≈ 0` would silently defeat slippage protection.
   Fix: `validateQuoteBuy`/`validateQuoteSell` mirror the curve +
   1%-floor-tax arithmetic (effectiveIn + refund == bnbIn, implied
   tax ≤ 1%, no zero-token positive-input buy, netIn ≤ grossIn).
6. **Permit-API fetch was unbounded and timeless.** `res.json()`
   buffered an arbitrary-size body (decoder caps run only after a
   full parse) and a hanging endpoint left the button disabled
   forever. Fix: 15 s `AbortSignal.timeout`, streamed read capped at
   4 MiB, strict UTF-8 decode. Wallet error display also capped /
   control-stripped, and a uint64 `votingEnd` beyond Date range no
   longer throws RangeError hiding the proposal.

## Assessed, no change

- Trailing-whitespace tail in the log file: next append lands after
  the spaces on the same line and still parses; harmless.
- Quote-then-send chain race: `send()` re-checks chain + account
  immediately before every tx (pass 8); quote consistency (5) bounds
  what a mid-flow switch could do to min-out.
- Log file permissions/symlinks: operator-controlled path, public
  log by design; single-process assumption unchanged (pass 10).

## Tests

2 new cases (quote consistency + wallet validators; persist
idempotency + backlog flush after failure) and 1 updated case
(double-persist semantics). Off-chain suite **114/114 PASS** (was
112), isolated copy of `tools/`+`web/`+`deployments/`;
`node --check web/app.mjs`. No contract code changed, forge results
stand (112/112 at pass 13).

## Not done

Permit API hosting (incl. proxy per-IP rate limits), authority key
ceremony with CC, Chapel stack still pre-pass-3..7 bytecode, page
not yet live-wallet tested, nothing deployed, no token issued, no
money spent. Pass 9–14 await GitHub sync; PLAN.md's mainnet platform
address still uncommitted locally.
