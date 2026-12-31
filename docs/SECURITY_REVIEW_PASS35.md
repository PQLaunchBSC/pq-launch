# Security review pass 35 — reader state/alert residuals, web/app.mjs residuals

Scope: `tools/reader_daemon.mjs`, `web/app.mjs`. Date: 2026-12-31.
No contract code changed. Every finding was reproduced before
fixing.

## 1. Alert handler could rewrite the pending retry

`deliverAlert` passed the caller's alert object to `onAlert`. The
pending-retry copy was taken only after delivery failed, so a
handler that mutated the alert and then threw left its edits in
the retry: the redelivered compromise alarm carried the mutated
`type`/`nonce` under the original dedupe key (reproduced). One
alert also shared its provider-head array with the freshness
inputs. The handler now receives a copy (array fields sliced);
the caller's object is never exposed.

## 2. status() error text was unnormalized and unbounded

Provider/handler code throwing a non-Error produced
`lastError: "error: undefined"` and `lastAlertError: undefined`;
a megabyte error message flowed into `status()` uncapped (the
pass-30 log-amplification class at the status surface). Error
text is now normalized (Error message, string as-is, otherwise
"unknown error") and capped at 500 chars; falsy throws are
wrapped. The raw error still reaches `onError` unchanged.

## 3. State loader accepted events contradicting their checkpoint

An event sitting exactly on a checkpoint block could carry a
different `blockHash` than that checkpoint and still load
(reproduced): corruption the writer cannot produce (placement is
checked against the canonical hash before commit), serving an
event from a fork the checkpoint history says never happened.
The loader now requires checkpoint-block events to carry the
checkpoint hash. Events between checkpoints have no stored hash
to check against and remain covered by the next poll's
placement/reorg checks.

## 4. Unchanged polls rewrote + fsynced the whole state forever

With the chain halted or the finalized head unmoved, every poll
rewrote the entire state history (temp + rename + two fsyncs)
even though nothing had changed (reproduced: new inode every
poll). Persist is now skipped when the state digest matches the
last durable write and the file is still in place; a
deleted/replaced file is rewritten, and skips are capped at 60
so an in-place external edit is overwritten within a bounded
number of polls (cf. snapshot publication, pass 32).

## 5. web/app.mjs residuals

- `fail()` stripped C0/DEL controls but not bidi/zero-width
  controls (pass 33 fixed `formatApiError`, not this surface): a
  wallet/RPC error carrying U+202E could visually reorder the
  log line into a fake success. Stripped now.
- The page log grew unbounded and every append re-laid-out the
  whole text (quadratic degradation in a long session). The log
  now keeps only the most recent ~20k chars past a 30k ceiling.
- Sell/vote `approve` sends had no eth_call preflight — the one
  send the simulation rule missed — so a reverting approve
  (paused token) cost gas. Both approves now simulate first.

## Assessed, no change

- `alertedKeys` count is not loader-bounded: keys for
  reorged-out events legitimately outlive the events, so no
  sound bound exists against current history.
- State file size is not capped: legitimate history grows
  without a principled ceiling, and a cap would brick a large
  deployment at restart.
- Sequential alert delivery and hung-handler attempt pile-up
  (pass 30/25 semantics): a timeout counts as undelivered and
  retries next poll; duplicates are allowed, loss is not.
- `ReadOnlySet` can be mutated via `Set.prototype.add.call` by
  in-process code; that code is the operator's own API layer,
  not an attacker surface.
- Duplicate/decode/persist poll failures age out through the
  staleness bound rather than pausing immediately (pass 20
  design); disagreement/reorg/chain-mismatch still pause at
  once.

## Tests

3 new cases in `tools/reader_daemon.test.mjs`. Off-chain suite
**198/198 PASS** (was 195); `node --check web/app.mjs` and the
changed module; local anvil smoke passed unchanged. No contract
code changed, forge results stand (113/113).
