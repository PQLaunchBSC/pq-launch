# Consumed-Nonce Reader + Issuance Reconciliation (item 2)

Status: design drafted 2026-12-27; the pure core (strict log decoding,
reconciliation, freshness gate, scan-range planning) is implemented in
`tools/consumed_nonce_reader.mjs` with tests in
`tools/consumed_nonce_reader.test.mjs` (2026-12-27). The polling daemon
landed 2026-12-28 in `tools/reader_daemon.mjs` (RPC `eth_getLogs` /
`eth_call`, atomic checkpoint persistence, provider-agreement and
freshness gates, reorg walk-back, at-least-once reconciliation
alerts; alert delivery is an injected callback, channel still CC's
call).
No production reader process is running yet; the stack it watches is
deployed on Chapel testnet only (public test authority key), with
nothing on mainnet. This document
specifies the last key-free piece around `tools/permit_signer.mjs`:
reading on-chain `PermitConsumed` events so the signer knows which
permits are spent, and reconciling those events against the public
hash-chained issuance log so a forged-permit launch is detected.

## Why this component exists

The signer core derives policy history from the issuance log merged
with consumed keys of the form
`consumedKey(chainId, permitAddress, launcher, nonce)`. Without a
trustworthy source for those keys, a launcher whose permit was already
consumed on chain still looks like they hold a live permit, so they
cannot get a new one until the 24h TTL expires. Worse, the rotation
runbook's primary compromise alarm — a `PermitConsumed` event with no
matching issuance-log entry — needs exactly this reader to fire.
One component serves both: policy input and intrusion detection.

## Inputs and trust boundary

- One or more JSON-RPC endpoints for the chain (BSC mainnet 56, Chapel
  97 for testnet). RPC output is untrusted input: a lying or stale
  endpoint must not be able to (a) hide a consumed permit, (b) invent
  one, or (c) suppress the compromise alarm.
- The set of watched deployments: every LaunchPermit address ever
  used, current and retired. Rotation does not switch the old stack
  off, so retired permit contracts stay watched indefinitely
  (see `docs/ROTATION_RUNBOOK.md`). Implementation note (pass 38):
  one reader-daemon instance watches exactly one
  (permitAddress, launchpadAddress) pair and its state file is bound
  to that namespace, so watching a retired stack means a second
  instance with its own state file — not repointing the live one.
- The issuance log (hash-chained, namespaced by
  `(chainId, permitAddress)`), verified with `verifyIssuanceLog`
  before any reconciliation result is trusted.

## Event decoding

`LaunchPermit` emits:

```
PermitConsumed(address indexed launcher,
               bytes32 indexed launchParamsHash,
               uint256 nonce,
               uint256 expiry)
```

The reader filters `eth_getLogs` by contract address and the event
topic0, computed at startup from the canonical signature string with
the repo's own keccak (`tools/keccak.mjs`) — never hard-coded from
memory, so a signature change cannot silently desync the filter.
Indexed `launcher` and `launchParamsHash` come from topics; `nonce`
and `expiry` from the data words. Addresses are normalized to
lowercase before keying; nonce is handled as BigInt end to end
(nonces are small today, but the type is uint256 and truncation would
corrupt keys silently).

Malformed logs (wrong topic count, short data) are not skipped
quietly: they increment a decode-error counter and raise an operator
alert, because a malformed log from a watched contract means the ABI
or the endpoint is not what we think it is.

## Scanning, checkpoints, reorgs

- Scan in bounded block ranges (provider `eth_getLogs` limits vary;
  start at 2,000 blocks and halve on range errors, never retry the
  identical failing range forever).
- Persist a checkpoint per (chainId, permitAddress): last scanned
  block number **and its block hash**, written atomically
  (write-temp-then-rename) only after the range's events are durably
  recorded. A crash therefore re-scans at most one range, and
  re-scanning is harmless because consumed keys are a set
  (idempotent by construction).
- Catch-up is chunked (pass 31): one poll scans at most
  `catchUpChunkBlocks` (default 20,000) past its starting
  checkpoint, commits that progress, and returns `catchingUp`
  (the poll loop re-polls immediately). A partial commit never
  opens the freshness gate, so a partial consumed set is never
  served as complete; a restart resumes from the last chunk
  checkpoint instead of rescanning the whole backlog. Full
  reconciliation runs on the completing poll, and each chunk's
  newly scanned events are also reconciled incrementally on the
  partial commit (pass 32) — the issuance log is complete locally,
  so an unmatched event alarms on its chunk instead of waiting
  for a catch-up that may stall on a provider error; dedupe keys
  recorded with the chunk keep the completing poll from
  re-firing it.
- Finality: only treat an event as consumed once its block is at
  least N confirmations deep. N is a deployment parameter; BSC
  finalizes quickly, but N must still cover ordinary reorg depth —
  propose N = 15 for mainnet, confirm against current BSC finality
  guidance before mainnet. Events between head and head-N are
  "pending": visible to monitoring, not yet fed to signer policy.
- Reorg handling: on each poll, re-check the checkpoint block hash.
  If it no longer matches the canonical chain, walk back to the
  last matching ancestor, drop consumed keys from orphaned blocks,
  and re-scan forward. Dropping a key is safe for policy (the permit
  becomes "live" again only if it is also unexpired, and on-chain
  `nonceUsed` remains the ultimate arbiter — a re-issued permit with
  a fresh nonce cannot double-spend the old one). Dropping must
  never erase a reconciliation alarm that already fired; alarms are
  append-only operator records, resolved by a human, not by reorgs.

## Fail-closed freshness rule

Signer policy is only as fresh as this reader. If the newest scanned
finalized block is older than a staleness bound (propose 5 minutes of
wall clock, **[CC to confirm]**), issuance pauses rather than guessing:
issuing against stale consumed-state can hand out a second live
permit, while pausing only delays launches. The same pause applies
if all RPC endpoints are unreachable or disagree on the finalized
head hash. Resuming is automatic once the reader is fresh and
consistent again; every pause/resume is logged with its reason.
Implemented as written since pass 20: the gate checks the finalized
block's timestamp (providers must agree on hash and timestamp; the
slowest provider bounds the finalized head), not just scan age —
stuck providers answer every poll, so scan age alone never trips.
The bound must exceed the confirmation lag (N × block time) plus
poll interval, or the gate never opens.

Cross-checking endpoints: with two or more independent providers,
compare finalized head hashes, the `eth_getLogs` results themselves,
and token metadata `eth_call` returns; on any disagreement, trust
neither for new issuance (pause) and alert. Logs must also lie
inside the requested range and carry the canonical block hash. A
single-provider deployment accepts that provider as a trust
assumption and must say so in the ops notes. (Pass 11; see
`docs/SECURITY_REVIEW_PASS11.md`.)

## Reconciliation (the compromise alarm)

For every finalized `PermitConsumed` event, look up
`(chainId, permitAddress, launcher, nonce)` in the issuance log:

- **Match, params hash and expiry equal** — normal consumption.
- **No log entry** — primary compromise signal: either the authority
  key signed outside the signer, or the log lost an entry. Both are
  incidents. Alert immediately with chain, contract, launcher,
  nonce, tx hash; follow `docs/ROTATION_RUNBOOK.md` (freeze issuance
  first, investigate second). Do not auto-resume.
- **Entry exists but params hash or expiry differs** — the signature
  that was consumed is not the one the log recorded; treat exactly
  like the no-entry case.
- **Log entry expired unconsumed** — normal; the live-permit slot
  frees at expiry. No alert.
- **Duplicate consumption of the same (launcher, nonce)** — impossible
  on chain (`NonceAlreadyUsed`); seeing it means endpoint or decoder
  corruption. Alert as an integrity error, not a compromise.

Reconciliation runs over the full history on startup (cheap at
launchpad volumes) and incrementally thereafter, so a reader that
was down during an incident still raises the alarm when it returns.

## Outputs

1. The consumed-key set handed to `permit_signer.mjs` policy checks,
   namespaced exactly as `consumedKey(...)` defines.
2. Operator alerts (unmatched consumption, decode errors, staleness
   pauses, provider disagreement), each with enough identifiers to
   act without re-querying: chainId, permit address, launcher, nonce,
   block number, tx hash.
3. A freshness heartbeat (last finalized block scanned + timestamp)
   the signer checks before every issuance.

## Not decided / not built

- Alert channel (who gets paged, how) **[CC]** — stderr plus an
  optional webhook are implemented; who watches them is ops.
- Confirmation depth N = 15 and the 5-minute staleness bound are the
  implemented defaults (`PQ_CONFIRMATIONS`, `PQ_STALENESS_MS`);
  confirm against BSC finality guidance before mainnet.
- Backfill start block is a required input (`PQ_START_BLOCK`); the
  reader refuses to start without one rather than scanning from
  genesis or, worse, from head, and refuses a state file recorded
  for a different deployment namespace or start block.
