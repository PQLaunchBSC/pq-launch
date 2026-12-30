# Security review pass 19 — name-screening freshness + snapshot publication

Scope: `tools/name_screening.mjs`, `tools/permit_api.mjs` (screening
inputs), `tools/permit_signer.mjs` (log entry shape),
`tools/issuance_log_store.mjs` (snapshot envelope + publication),
`docs/PERMIT_ISSUANCE.md`. Date: 2026-12-30. No contract code
changed. Findings 1–6 were reproduced against the pre-fix code before
fixing.

## Findings fixed

1. **Duplicate-pair screening only saw finalized launches.** The
   screen reads the launched-token index, which reflects finalized
   launches only, so two permits for the same (name, symbol) pair
   issued to different launchers before either launched both passed
   (reproduced: 201 + 201 with an empty index) and both could launch
   as indistinguishable copycats — a 24h window, no race required.
   Log entries now carry `namePairHash` (domain-tagged keccak of the
   screened skeleton pair, inside the entry hash; the name itself is
   never published), and `POST /permits` rejects a pair reserved by
   this deployment's log: consumed permits reserve permanently (the
   token exists whether or not the index has caught up), unconsumed
   ones until expiry + 1h finality grace
   (`NAME_RESERVATION_GRACE_SECONDS`; issuance already stops when the
   reader is stale, so a fresh index missing a pre-expiry launch is
   a minutes-scale finality lag). The holder's own live permit still
   answers 409 `live_permit_exists`, not 422. Pre-pass-19 entries
   (no `namePairHash`) are rejected by `verifyIssuanceLog`, not
   reinterpreted — no production log exists yet.
2. **Malformed screening inputs failed open.** An index entry
   without string name/symbol skeletoned to `''` and was silently
   skipped (duplicate detection off for that token, while
   `GET /tokens` 503s on the same index), and a consumed key in a
   non-canonical format (e.g. checksummed address) never matches
   `consumedKey()`, silently freeing live slots. Reproduced: POST
   against `[{name: null, symbol: null}]` returned 201. The API now
   validates index entry shapes (string, non-empty, 256/64 caps as
   in `buildLaunchedIndex`) and consumed-key format before
   screening/policy, answering 503 `upstream_unavailable` — the same
   fail-closed rule as a throwing provider. `screenTokenName` itself
   also reports `invalid_launched_index` for malformed input instead
   of screening against a partial index.
3. **Screening re-skeletoned the whole index per POST.** Every
   request ran NFKD + folds over every launched name/symbol
   (reproduced ~33–80 ms per screen against a 20,000-entry index) —
   unauthenticated work growing with launches, the amplifier pass 18
   removed from `getLaunched` but not from its consumer. Pair
   skeletons are now cached in a WeakMap keyed by index identity,
   only for frozen arrays (the reader's index is frozen, entries
   included, so identity cannot go stale; mutable arrays are re-read
   every call). Cached screen against 20k entries: ~0.04 ms.
4. **Ticker + "Official" impersonation passed.** Long brand names
   are containment-blocked ("Bitcoin Official" since pass 10), but
   the short tickers were only exact-reserved: "BTC Official",
   "Official ETH", "USDT Verified", "Real BNB", "Cake Original"
   all passed (reproduced). Reserved skeletons glued to an
   impersonation affix (`official`, `officialcoin`,
   `officialtoken`, `theofficial`, `verified`, `real`, `original`,
   either side) now reject as `reserved_name`/`reserved_symbol`.
   Generic suffixes stay allowed ("BTC Party", "Cake Moon").
5. **Latin small capitals bypassed every check.** "ʙɪɴᴀɴᴄᴇ" renders
   as BINANCE but NFKD does not fold small capitals, so it passed
   reserved, brand, and duplicate checks (reproduced). Small
   capitals now fold to their letters (including the ǫ small-q
   substitute, pre-folded because NFKD decomposes it to o + ogonek
   before the homoglyph pass).
6. **Snapshot envelope accepted unauthenticated fields, and there
   was no atomic publication path.** Entry fields have been exact
   since pass 10, but `verifyPublicSnapshot` accepted extra
   top-level fields (reproduced: `{...snapshot, signature: '0xdead',
   chainId: 56}` verified), letting a mirror attach fake claims a
   valid chain appeared to bless; an array carrying the fields also
   verified. The envelope is now exact (`bad_envelope`). Separately,
   nothing published snapshots atomically — an operator writing
   `JSON.stringify(publicSnapshot())` directly would serve torn
   reads to mirrors. New `store.publishSnapshot(path)` writes a
   temp file in the same directory (unlink + exclusive create
   `wx` 0o600, the pass-17 state-file pattern, so a planted temp
   symlink is removed not followed), fsyncs, renames over the
   target (replacing a target symlink rather than writing through
   it), and fsyncs the directory. Only the persisted prefix is
   published, as before.

## Assessed, no change

- **Snapshot freshness / rollback.** An old prefix snapshot verifies
  forever, and an empty (genesis) snapshot is indistinguishable
  across deployments (entries carry the namespace; an empty
  snapshot has none). Verification proves integrity, not currency:
  mirrors must compare `count`/`headHash` against the latest anchor
  seen and refuse rollback. Documented in `PERMIT_ISSUANCE.md`; no
  code change can manufacture a trust anchor.
- **Reservation squatting.** An abandoned permit squats its pair
  until expiry + grace (~25h). Per-address rate limits bound this;
  sybil squatting is inherent to the decided open-application model
  (same residual family as slot-burning, already flagged for CC).
- **`namePairHash` is dictionary-checkable** for guessable pairs,
  exactly as `launchParamsHash` already is for full params. It is a
  reservation key, not a secrecy mechanism; publishing the name
  itself would be strictly worse.
- **Non-Latin scripts are not folded** beyond the existing
  Cyrillic/Greek homoglyphs. Cherokee etc. are distinct scripts;
  folding them would corrupt legitimate names' skeletons. Small
  capitals are stylistic Latin, which is why they fold.
- **Finalized-head progression.** Freshness gates on scan age and
  provider agreement, not on the finalized head advancing. If the
  head halted for >1h past a permit's expiry while polls kept
  succeeding, a reservation could lapse before that launch
  finalized. Head-timestamp freshness is a hosting-time decision;
  recorded here as a residual, not silently assumed away.
- Snapshot publication *hosting* (repo / object storage / IPFS)
  remains CC's choice; `publishSnapshot` is only the local atomic
  primitive that hosting will call.

## Tests

7 new cases (ticker-affix + small capitals, malformed index +
skeleton cache, pending-pair reservation incl. own-live 409 and
expiry+grace release, consumed-pair permanent reservation,
malformed index/consumed 503s, `namePairHash` chain binding +
legacy entry rejection, snapshot envelope + atomic publish incl.
symlink cases) plus `namePairHash` added to append fixtures and a
malformed-append case. Off-chain suite **136/136 PASS** (was 129);
`node --check web/app.mjs`; local anvil smoke passed unchanged
(consumePermit ok, replay reverts `NonceAlreadyUsed`). No contract
code changed, forge results stand (112/112).
