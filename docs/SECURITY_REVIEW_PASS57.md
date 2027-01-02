# Security Review Pass 57 — permit recovery, wiring cross-checks, pending-tx guard

Date: 2027-01-02. Scope: the three pass-56 residuals (lost-201 permit
recovery, reader/CONFIG on-chain wiring verification, pending-tx guards
for non-launch actions). Three parallel read-only audits first, then
implementation in disjoint file sets. No contract changes; the Chapel
stack needs no redeploy for this pass. No High findings.

## 1. Lost-201 permit recovery (medium availability)

Issuance is write-before-release and the signature is stored nowhere, so
a lost 201 burned the 1-live slot for up to 24h, counted against the
daily cap, and squatted the name pair for expiry + 1h grace; a page
reload losing a received permit landed in the same 409 trap.

Fix: `POST /permits/recover` returns the **same** log entry's permit —
same nonce, expiry, digest, logSeq — with no log append and no
quota/screening/reservation movement (a recovery that minted a new
permit would be a quota bypass). Production signing is deterministic
and the entry stores the digest, so recovery re-signs the stored digest;
no signature storage, no schema change.

- Ownership proofs are purpose-separated: `PermitRequest` vs
  `PermitRecovery` primary types (same fields/domain), so a captured
  issuance proof cannot retrieve a signature. Recovery proofs are
  single-use (in-memory hash set pruned at deadline, v canonicalized);
  the claim is taken immediately before signing, so a proof that gets
  404/503 is not burned, but a released signature can never replay.
- Selection binds by recomputed `launchParamsHash` (never the name-pair
  skeleton), this namespace's chainId/permitAddress only, expiry
  inclusive, not consumed; zero matches → generic 404, more than one
  live match or digest recompute mismatch → 503 signing nothing.
- Write-before-release preserved: persist backlog flushed first and
  `persistLogEntry(entry)` awaited (resolves `dirSyncPending`) before
  signing; persist failure → 503, signer not called.
- Screening and the launched index are deliberately skipped (exact
  params-hash match proves already-screened params); consumed-set
  provider failure fails closed 503. The route runs through the same
  serialized, bounded HTTP queue as issuance (429/415/405 inherited).
- Frontend: transport failure, undecodable 201, or 409
  `live_permit_exists` triggers exactly one recovery attempt with a
  fresh `PermitRecovery` signature; recovery failure rethrows the
  original error. This also fixes reload-loss via the 409 path.

## 2. On-chain wiring cross-checks (medium, operator misconfiguration)

No off-chain code called `permitContract()`, `consumer()`,
`authorityPkHash()`, `factory()`, or `verifier()`; env/CONFIG wiring was
shape-validated only. A one-address paste error during rotation could
open issuance with screening/alarm blind, or send page value to
unverified targets.

- Reader: every poll, after finalized-head agreement and before
  scanning/serving, checks `launchpad.permitContract() == permit`,
  `permit.consumer() == launchpad` (zero = never wired), and
  `permit.authorityPkHash() == expected` via provider-agreement calls
  at the finalized block, strict one-word decode. Mismatch clears
  freshness, fires an episode-keyed `wiring_mismatch` alert (persisted
  if undelivered), and fails the poll so issuance stays 503.
  `authorityPkHash` is a required daemon option so it cannot be
  silently skipped.
- Page: `verifyConfigWiring` checks 19 pointers/economics at one pinned
  block before any send path — the full CONFIG pointer graph anchored
  contract-to-contract, plus economics constants held in code (creator
  share 7000, virtual reserve 5 BNB, graduation 16 BNB, tokens-for-sale
  8500 bps, LP recipient burn address) and platform sanity. Memoized
  per chainId, wallet re-asserted after, fail closed. Verified live
  read-only against the redeployed Chapel stack: all 19 checks pass.

Residual: a coherent clone stack passes internal checks — the pinned
`authorityPkHash` is the trust root; `PQ_START_BLOCK` set after some
launches remains operator discipline.

## 3. Pending-tx guard for non-launch actions (medium)

The action lock covered only the click, `simulate` at `latest` cannot
see a pending tx, and pass 56's `txMayHaveBeenSent` tag was consumed
only by launch — so buy could double-spend BNB on ambiguous-error retry
or re-click while pending, sell/vote could double-execute with residual
allowance (vote double-lock crossing takeover bars), approve looped
gas, propose/withdraw/execute wasted gas on duplicate reverts.

Fix: one global in-memory pending slot for all non-launch sends.
`assertNoPendingTx()` is the first statement of buy/sell/propose/vote/
withdraw/execute (before quote-arming, loads, approve branches);
`guardedSend` wraps exactly the 8 non-launch send sites; ambiguous
send errors record `sentUnknown` blocking until reload; pending receipt
blocks, success/reverted clears; `connect()` does not clear the slot;
launch keeps its own permit-cache guard. Pre-broadcast failures tagged
`txMayHaveBeenSent` now block until reload — fail-closed, consistent
with launch. Reload loses the record (same limitation as launch).

## Tests

Forge **155/155 PASS** (no contract edits); off-chain **328 pass + 1
skipped / 329** (was 301 + 1); `node --check web/app.mjs`; local anvil
smoke passed; `verifyConfigWiring` live-checked against Chapel.
