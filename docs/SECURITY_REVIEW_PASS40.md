# Security review pass 40 — permit API/HTTP residuals, reader daemon residuals

Scope: `tools/permit_api.mjs` (the HTTP adapter's handler contract),
`tools/reader_daemon.mjs`, and the two event cores it feeds
(`tools/consumed_nonce_reader.mjs`, `tools/launched_token_index.mjs`).
Every finding reproduced before fixing.

## Permit API findings fixed

1. **Query parameters on `POST /permits` were silently ignored.**
   `POST /permits?dryRun=1` issued a real permit and burned the
   caller's rate-limit slot for what read as a rehearsal; a direct
   caller passing the query embedded in the path
   (`path: '/permits?dryRun=1'`) had it silently dropped the same
   way. Issuance now refuses any non-empty query (400
   `invalid_params`), in separate, embedded, and `URLSearchParams`
   form. An embedded query on a paged GET is honored once;
   supplying it both embedded and separately is refused instead of
   one half silently winning.
2. **Unknown page parameters were silently ignored.** A typo'd
   `GET /tokens?AFTER=500` served the first page, so the caller
   paged from a cursor it never asked for. The paged GETs now
   accept only `after`/`limit`; anything else is 400.
3. **Malformed provider output could throw out of `handle()`.** A
   launched-index entry whose `name` getter throws, or a consumed
   Set whose iterator throws, escaped as a raw exception on the
   POST path, while `GET /tokens` mapped the same shapes to the
   malformed-index 503 (pass 26). `handle()` now guarantees a
   coded `{ status, json }` reply: anything not already mapped
   inside is the fail-closed 503 `upstream_unavailable`, and
   nothing is signed.

## Reader daemon findings fixed

4. **`eth_getLogs` had a byte cap but no count cap.** Inside the
   old 32 MiB response cap, ~10M tiny malformed log objects
   (`{},` is 3 bytes) could OOM the process in `JSON.parse`
   before any decoder ran; inside any byte cap, millions of
   entries still reached canonical comparison (sort + join per
   provider) and the decoders. The response cap is now 8 MiB and
   a range may return at most `MAX_LOGS_PER_RANGE` (10,000) logs:
   over the cap the range halves and rescans (both in
   `createJsonRpcClient`, so real endpoints engage the daemon's
   halving, and in `getLogs` itself for injected RPCs), so a
   legitimately dense range still scans in pieces. A single block
   over the cap fails the poll — a launch costs ~7.4M gas and a
   bare consume ~1.37M (measured), so even a 100M-gas block holds
   at most ~75 launches / ~730 consumptions; 10,000 in one block
   is endpoint corruption, not density.
5. **Zero-valued event fields passed decode and persisted.** Zero
   launcher/token/creator topics, zero params/transaction/block
   hashes, and zero permit expiry (impossible on chain:
   `LaunchPermit` requires a future expiry — unlike nonce 0,
   pass 23, which stays decodable) all passed shape checks,
   entered reader state, and served in the index until the API's
   pass-34 zero checks 503'd the listing page containing them.
   Both decoders, `buildLaunchedIndex`, the daemon's block-hash
   reads (a zero checkpoint hash would have made the loader
   refuse the daemon's own state), and the state loader now
   refuse zero values at their layer, so writer and loader agree
   on what can exist.

Assessed, no change: query strings on the read-only
`/health`/`/authority-pk` GETs (ignored, nothing issued or paged);
state-file size and `alertedKeys` count (both grow legitimately
with history and retained reorg alarms — a cap would brick a
valid state); reconciliation of a zero params hash stays an
unmatched-event alarm at that layer (the decoder is the gate).

## Tests

5 new off-chain cases (API query/throwing-provider matrix, log
count-cap halving + single-block refusal + client cap, zero-field
state-loader refusals, zero-field decoder refusals in both cores).
Forge **116/116 PASS**; off-chain **219/219 PASS** (was 214);
`node --check web/app.mjs`; local anvil smoke passed
(`consumePermit` ok, replay reverts `NonceAlreadyUsed`).

## Not done

Hosting choice (incl. proxy rate limits + headers) and production
key ceremony remain CC decisions; page not yet live-wallet tested;
no production token issued, no money spent, nothing deployed to
mainnet; pass 29–40 await GitHub sync (PLAN.md mainnet platform
address still uncommitted locally and excluded).
