# Security review pass 53 — graduation brick fix + residuals sweep

Date: 2027-01-02 10:00 CST. Scope: pass 52 residuals first
(mid-poll alert persistence, reader cache identity, name-screening
coverage, reserved-names duplicate keys), then three parallel
read-only audits (contracts + deploy script, off-chain Node
services, frontend). Candidates reproduced or code-path verified
before fixing.

## Headline finding (high, contracts)

### 1. `seedPool()` always reverted against the real PancakeSwap pair

The pair is pre-registered at launch and its TaxToken balance is
zero at graduation. `seedPool()` calls `pair.skim(lpRecipient)`
before enabling pair trading; the real PancakePair `skim`
(Uniswap V2 body) unconditionally transfers **both** tokens,
including a zero amount for the TaxToken side. `TaxToken`'s
pre-graduation pair lock had no zero-amount exemption, so the
zero transfer reverted `PairTradingLocked`, `seedPool` reverted,
and every graduated token was bricked: curve trading halted,
pair trading never enabled, 16 BNB trapped with no withdrawal
path.

All three test mock pairs skipped zero transfers in `skim`,
diverging from the real pair exactly on this point — which is
why 52 passes and a green suite missed it. Making the mocks
unconditional reproduced it immediately (4 failing tests:
graduation seeding, end-to-end launch→graduate→seed, fuzz
graduation seeding).

Fix: zero-amount transfers are exempt from the pair lock (they
move nothing; any positive amount still locks), and all three
mock `skim`s now transfer unconditionally so this class stays
covered. A Chapel fork / real-pair graduation test remains
worth doing before mainnet (CC's call; nothing deployed here).

### 2. Chain system contracts blacklisted on chain (low)

Pass 52 blocked BSC system contracts (0x1000–0x1008, 0x2000),
precompiles (0x01–0x0a) and 0x71 in the frontend only.
`RevenueTakeover.propose` now blacklists them on chain,
`TokenFactory` refuses them as platform / LP recipient /
creator, and the deploy script checks platform/LP in both
modes. A factory with platform = 0x71 can no longer even be
deployed (the pass-52 deploy-guard test now asserts the
constructor refusal; the script check remains for pre-pass-53
external factories).

## Reader daemon (off-chain)

- **Mid-poll alert payloads persist across restart** (pass 52
  residual): `pendingAlerts` in the state file, synced on every
  change, strictly validated on load (mid-poll key, matching
  type, chain id, bounded payload, not already alerted), seeded
  into the retry map at startup. Pre-pass-53 state files without
  the field still load. The retained set is capped at 1024 so a
  persisted list can never exceed what the loader accepts.
- **`provider_block_disagreement` key is per-episode**, not
  per-block: the pass-51 finalized recheck reads
  `blockHashAll(finalized)` every poll, so a hash-flipping
  provider minted a new alert key per poll — spam, unbounded
  `alertedKeys`/pending growth, and (with persistence) a state
  file the loader would refuse on restart.
- **Metadata/index failure no longer suppresses the compromise
  alarm**: reconciliation now runs before metadata fetch and
  index build. A launched token whose `name()` exceeds the index
  caps used to throw every poll before reconciliation, so its
  `unmatched_launch` alarm (and every other unmatched event in
  range) never fired. On metadata/index failure the poll still
  aborts closed, but delivered-alert dedupe keys are merged into
  committed state and persisted first, so the alarm fires once,
  not per poll.
- **Provider chain mismatch fires an alert**
  (`provider_chain_mismatch:episode`), like provider
  disagreement; previously only a poll-failure log line.
- **Consumed/launched caches keyed by event version**, not state
  identity (pass 52 residual): state identity changed on every
  poll commit, forcing a full index rebuild on the first request
  after each poll (~100 ms at 20k entries) even when nothing
  changed.
- Canonical log comparison caps topics/data shape before
  stringify (millions of empty topics amplified every poll).

## Permit service / API / screening (off-chain)

- **Name-screening coverage** (pass 52 residual): `wbtc`/`weth`
  reserved, `wrapped` impersonation affix ("Wrapped BTC"),
  leet `9 -> q` ("P9Launch"), stroked `ŧ -> t` ("ŧether").
- **Reserved-names duplicate JSON keys refused**: `JSON.parse`
  kept the last duplicate, so `{"name":"Real","name":"Fake",...}`
  screened the wrong pair. New `hasDuplicateObjectKeys` scanner
  (any depth) in `permit_http_server.mjs`, enforced in
  `readReservedNamesFile`.
- **Runtime config validation**: `createPermitServiceRuntime`
  re-checks chain support, mainnet confirmation, loopback bind,
  host/port/poll/snapshot/confirmations/staleness ranges and
  rpcUrls presence. A hand-built config missing host/port bound
  the plaintext API on all interfaces; missing `snapshotMs`
  armed a ~1 ms snapshot-rewrite timer.
- **Seed / reserved-names files**: `O_NONBLOCK` open (a FIFO
  seed path hung startup forever) + bounded fd reads (size cap
  was checked on stat, read was to EOF).
- RPC duplicate detection canonicalizes trailing slashes
  (`/api` vs `/api/` counted as independent providers).
- Screening extras capped at 4096 entries / 512 chars (brand
  containment scans every extra per POST in the serialized
  queue).
- Consumed-key regex: chain-id segment canonical
  (`[1-9][0-9]{0,15}`); own-live-permit exemption uses inclusive
  expiry (`>= now`), matching pass 52.
- Issuance-log `persist()` snapshots `seq`/`entryHash` once and
  bounds the backlog loop by log length (getter entry could
  append literal `undefined` lines and brick reopen).
- `check_precompile_chapel.mjs`: response body capped while
  streaming (was buffered whole before the cap), redirects
  refused.

## Frontend

- **Buy/sell require a reviewed quote**: clicking Buy/Sell
  without a comparable displayed quote (no Quote click, or input
  changed after quoting) now stores the fresh quote as displayed
  and refuses the click for re-confirmation, instead of signing
  a min-out derived from a quote the user never saw.
- **Deviation gate and slippage no longer compound**: min-out is
  the higher of the fresh and displayed slippage floors (fresh
  1% below displayed + 1% slippage used to allow ~2% below
  reviewed).
- **Quote block freshness**: the pinned head's timestamp is
  checked against the local clock (max age 120 s, max future
  60 s); a lagging RPC's self-consistent stale snapshot priced
  min-out off old state.
- **Never-used beneficiary warning**: codeless + nonce 0 warns
  (predicted future contract address looks like a fresh EOA);
  warn-only, a fresh wallet trips it too.
- Summary logs before the ownership-proof signature popup
  (human units), takeover propose and execute; vote summary
  names the token being locked.
- C1 controls (U+0080–U+009F) stripped from error text in both
  copies, matching pass 52's forbidden-name set.
- Token list note states the list is API-asserted and addresses
  should be verified on chain before buying elsewhere.

## Assessed, no change / residuals

- Token-list identity is still API-asserted, not chain-verified
  (warning added; verification needs a read RPC or wallet-gating
  the list — design choice, not a silent fix). In-page takeover
  use is registry-checked downstream.
- Beneficiary at a predicted future contract address: warn-only
  (above); on-chain it is indistinguishable from a fresh EOA.
- Factory-config system addresses (platform/WBNB/LP) are resolved
  live from the factory in the page; the contract blacklists
  them from its own getters, so a lying RPC cannot make the
  on-chain propose accept them.
- Beneficiary inspection is ~15–20 sequential eth_calls
  (availability only; each read is time-bounded).
- Recoverable reorg walk-back drops finalized events without an
  operator alert (only unrecoverable alerts); backstops exist
  (expiry+grace reservation, nonce = log max+1).
- Chapel deployment still predates pass-51 `LaunchDeployer` and
  now the pass-52/53 contract changes; redeploy is CC's call.
  Nothing deployed this round.

## Tests

- Forge: 153/153 PASS (same count; skim-fidelity mocks,
  zero-transfer lock exemption, chain-system blacklist cases
  extended inside existing tests). Sizes: TokenFactory 12,981 B,
  RevenueTakeover 9,482 B, TaxToken 5,516 B, LaunchDeployer
  17,788 B — all within EIP-170.
- Off-chain: 280 pass + 1 skipped / 281 (was 272 + 1; +8 across
  reader_daemon, name_screening, permit_http_server,
  permit_service_main, frontend_core).
- `node --check web/app.mjs`; local anvil smoke passed.
- No token issued, no money spent, nothing deployed to mainnet
  or testnet, nothing synced to GitHub this round (pass 46–53
  await sync, awaiting CC approval; PLAN.md's mainnet platform
  address still uncommitted locally and excluded from the sync
  batch).
