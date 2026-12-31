# Security review pass 31 — reader catch-up partial commit, deploy-script residuals

Scope: `tools/reader_daemon.mjs` (the pass-30 deferred catch-up
design), `script/Deploy.s.sol` (+ `test/DeployGuards.t.sol`,
`README.md`, `docs/CONSUMED_NONCE_READER.md`). Date: 2026-12-31.
No contract code changed. Every finding was reproduced before
fixing.

## 1. Initial catch-up was one unbounded poll; failure discarded all progress

A startBlock far behind the finalized head scanned in a single
`pollOnce` with no incremental checkpoint (reproduced: ~100k
blocks = 100 `eth_getLogs` calls in one poll), and a provider
error mid-scan persisted nothing — a restart rescanned from
startBlock, so a flaky provider could keep the gate closed
forever by failing each attempt partway through a long backlog.

Chunked partial commit, designed so the partial state can never
be served as complete:

- One poll scans at most `catchUpChunkBlocks` (new option,
  default 20,000 = ten default ranges) past the checkpoint it
  started from — measured after any reorg walk-back, so a reorg
  rescan is chunked too — then commits through the existing
  atomic persist path (checkpoint + events + metadata for the
  chunk's tokens; the state loader's invariants hold for every
  partial commit, so a restart resumes from the chunk checkpoint
  and never rescans committed ranges).
- A partial commit clears every freshness input instead of
  refreshing them: the gate stays closed during initial catch-up
  and closes immediately if a previously fresh daemon falls
  behind (provider-lag recovery jumping the finalized head past
  one chunk), rather than serving the partial consumed set /
  screening index until the staleness bound ages out.
  `status()` reports `catchingUp` + `catchUpTargetBlock`;
  `finalizedBlock` keeps naming the last *complete* scan.
- Reconciliation runs only on the completing poll: compromise
  alarms fire once, against the full set, with the same
  at-least-once/dedupe semantics as before (per-chunk reconcile
  would re-match O(history) per chunk and alarm against a
  partial set). Undelivered alerts from an earlier complete
  poll stay pending across chunks and retry on completion.
- Mid-poll alert episode keys are pruned (and undelivered keys
  cleared) only on a complete poll, mirroring pass 30: a chunk
  boundary must not re-arm an alarm whose episode may still be
  ongoing past the chunk.
- `start()` re-polls immediately while `catchingUp` instead of
  waiting the interval per chunk; `stop()` cancels a pending
  immediate tick, and the interval/catch-up chains cannot
  double-schedule.

Reorg semantics unchanged and now exercised mid-catch-up:
checkpoint hash is verified every poll, walk-back drops events
above the matching ancestor (chunk checkpoints included), alarms
already fired stay fired.

## 2. Deploy mode b burned the one-time consumer on unusable factories

`TOKEN_FACTORY` mode checked only that the address was a
contract, then irreversibly registered the new Launchpad as the
permit's consumer (reproduced in `DeployGuards`: both cases
below deployed successfully pre-fix):

- If the factory's `launchpad()` slot was already wired to a
  different Launchpad, `createToken` reverts `NotLaunchpad`
  forever — the permit could never launch, and the consumer
  registration cannot be undone. The script now probes
  `launchpad()` before broadcasting and reverts if it is set.
- On mainnet, mode b bypassed every CC-parameter check
  full-stack mode enforces: a factory with wrong economics
  (virtual reserve / graduation / sale share / creator share),
  zero platform/LP recipient, or swapped Pancake/WBNB wired in
  silently and immutably. Mainnet mode b now probes the
  TokenFactory getters and requires CC's parameters exactly,
  plus the pass-22 Pancake/WBNB interface probes. A generic
  `ITokenFactory` without the getters stays usable on
  testnet/anvil (loud warning) and is refused on mainnet.
- The script still cannot call `factory.setLaunchpad` (only the
  factory's deployer may), so that step remains the operator's;
  the run now logs it as an explicit warning instead of leaving
  a silently half-wired stack, and README/header say so.

## Assessed, no change

- Reconciliation alarm latency during catch-up: an unmatched
  event in an early chunk alarms only when catch-up completes
  (total scan time is unchanged from the old unbounded poll and
  the gate is closed throughout; if catch-up stalls on a
  provider error, the alarm waits with it). Per-chunk reconcile
  trades O(history) matching per chunk for earlier alarms;
  deferred unless catch-up stalls become a real operating mode.
- A metadata `eth_call` failure loses the current chunk's scan
  progress (bounded by the chunk size; retry rescans at most
  one chunk), and the launched-index rebuild runs per chunk
  when the launched set changed — both operator-paced costs,
  not attacker-triggered.
- Chunk-spaced checkpoints fill the 128-entry checkpoint history
  during a long catch-up, so a reorg walk-back may rescan up to
  a chunk; deeper-than-history reorgs still pause + alert for
  operator reset, as before.
- The first completing poll after a restart still pays one full
  issuance-log verification (pass-30 residual; gate closed
  throughout). A very large operator-set `catchUpChunkBlocks`
  reintroduces the unbounded poll — operator configuration,
  validated only as a positive integer like `maxRange`.
- Deploy: a typo'd `PLATFORM_ADDRESS`/`LP_RECIPIENT` cannot be
  validated beyond non-zero/collision checks (operator must
  verify the logged config); canonical Pancake/WBNB addresses
  are not pinned, only interface-probed; full-stack env vars
  left set in permit-only mode are ignored (mode selection is
  the explicit flag, the log states no launchpad was deployed,
  and the state is recoverable); a mid-broadcast failure orphans
  a partial stack with no funds at risk — rerun deploys fresh.

## Tests

3 new reader cases (chunked commit + restart resume + deferred
alarm; fresh-then-behind gate closure + immediate re-poll;
reorg mid-catch-up) and 2 new deploy-guard cases inside the
existing sequential `DeployGuards` test. Off-chain suite
184/184 PASS (was 181); `forge test` 113/113 PASS;
`node --check` on the changed module and `web/app.mjs`; local
anvil smoke passed unchanged.

## Not done

Hosting choice (VPS/domain, proxy rate limits + security
headers, snapshot target) and the production key ceremony
remain CC decisions; no process running anywhere, page not yet
live-wallet tested, no token issued, no money spent, nothing
deployed to mainnet, nothing synced to GitHub this round
(pass 29 + 30 + 31 await sync; PLAN.md's mainnet platform
address still uncommitted locally).
