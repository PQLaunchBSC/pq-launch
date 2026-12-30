# Security review pass 28 — keccak/frontend encoder residuals, reader state file

Scope: `tools/keccak.mjs`, `tools/frontend_core.mjs` (encoder /
validator residuals), `tools/reader_daemon.mjs` state-file paths
(plus the state-adjacent quantity caps in
`tools/consumed_nonce_reader.mjs` / `tools/launched_token_index.mjs`).
Date: 2026-12-31. No contract code changed. Every finding was
reproduced before fixing.

## 1. Token-list decoder kept the pre-pass-27 forbidden-char set

Pass 27 widened the invisible/bidi forbidden set in
`buildPermitRequest`, `permit_request.mjs`, and `permit_api.mjs`,
but `decodeTokenListResponse` had its own older copy: a hostile
index entry carrying a bidi isolate (U+2066), Arabic letter mark,
line separator, soft hyphen, braille blank, or Hangul filler
still decoded and rendered. The frontend now has one
`FORBIDDEN_NAME_RE` shared by the issuance request and the list
decoder. Code-point caps in the list decoder, `buildPermitRequest`,
`encodeLaunch`, and `buildLaunchedIndex` also spread the string
(`[...value]`) before checking length — a pasted/hostile megabyte
name allocated a million-entry array before rejection; UTF-16
length is checked first now (cf. pass-17 state loader).

## 2. Exported helpers hashed/encoded unvalidated input; errors echoed it

- `bytesToHex` accepted any iterable: `[256, -1]` encoded to the
  invalid hex `0x100-1`, `'ab'` to `0x0a0b`. Uint8Array only now.
- `hexToBytes` and several frontend validators interpolated the
  whole untrusted input into the error message — a malformed
  megabyte address/chain-id/bigint landed verbatim in the error
  the page renders. Echoes are bounded (`short()`).
- `deriveMetadataHash` ran before `buildPermitRequest`'s caps in
  the page (it is evaluated as its argument): a megabyte name
  took ~6 s of keccak before rejection, a missing name hashed a
  canonical form with the field dropped, and a zero launcher /
  supply above the 1e30 cap hashed happily. It now shares the
  issuance name/symbol validation and pins launcher/supply.
- `verifyAuthorityPk` fully decoded and hashed an unbounded hex
  string (~2.5 s at 2 MB) to answer a question whose only true
  input is 38,112 bytes; the exact size is pinned first, as in
  `encodeLaunch` (pass 23). `selector()` likewise hashed coerced
  non-strings (`selector(null)` hashed `"null"`).

## 3. Frontend validators/encoders failed open on malformed shapes

`validateQuoteSell({ netIn: 100n }, 100n)` passed with
`bnbOut === undefined` (every comparison false), and
`validateQuoteBuy(null, ...)` threw a raw TypeError; quote fields
are type-checked as uint256 first. `assertTakeoverAction`
withdraw only excluded status `Voting`, so a fabricated status
string passed the gate — unknown statuses now fail closed for
every action. `encodeApprove` built `approve(0, amount)` and
`encodeSell(0, 0)` built a `sell` that reverts `ZeroAmount` —
both guaranteed-revert calldata (pass 15/23 class), refused
locally; `approve(spender, 0)` revoke stays legal. `parseUnits`
returned values above uint256 that only failed later inside
`word()`; it refuses them at parse time.

## 4. Future startBlock served an empty index as fresh

With `startBlock` ahead of the finalized head, `pollOnce` fell
through the scan loop, marked the scan fresh, and
`getConsumed()` / `getLaunched()` served empty sets as complete
— a typo'd future deploy block silently disabled the
duplicate-name screen and the live-permit check until the chain
reached it. The poll now fails `start_block_ahead` and the gate
stays closed; a deploy block ahead of finality waits, failing
closed, until it finalizes.

## 5. State-file open/persist residuals

- A `statePath` in a missing directory loaded as empty state and
  then failed every poll at persist with a raw `ENOENT` (cf.
  pass 26's log store). The parent directory is checked at open.
- `existsSync` + `readFileSync` on a FIFO blocks forever at
  startup; a directory surfaced as the misleading "not valid
  JSON". The path is stat'ed first: missing (or broken symlink,
  which the atomic rename replaces) is fresh state, present but
  not a regular file refuses to open.
- Field caps were width-only: a 78-digit nonce can exceed
  uint256 and a 20-digit block/logIndex can exceed uint64. The
  loader now caps values too — and so do the sources, because an
  oversized `logIndex`/head quantity from a provider decoded,
  persisted, and then bricked every restart in a rescan loop:
  both log decoders, the daemon's `parseQuantity`, `startBlock`,
  `buildLaunchedIndex`, and both reconcilers cap at
  uint64/uint256 as appropriate.

## Assessed, no change

- Zero launcher/token/creator/params-hash in decoded events or
  state: a compromised-key consumption can really carry some of
  these, and the reconciliation alarm is the point — rejecting
  at decode would wedge the poll and suppress the alarm, while
  serving them frees no slot and lists no usable token. The
  state loader deliberately accepts anything the writer can
  persist, so restart never bricks on writer-produced state.
- No total state-file size / event-count cap: legitimate state
  grows with every launch, so any fixed cap eventually bricks a
  successful deployment; per-field caps, checkpoint-count cap,
  and the regular-file check bound the corruption cases. A
  planted `alertedKeys` entry could pre-dedupe a future alarm,
  but write access to the state file already controls the served
  consumed set and index — that file is operator-trusted.
- `encodeQuoteBuy(0)` / `encodeBuy(0)` stay legal: read-only /
  min-out semantics the quote validators and `slippageMinOut`
  already gate; only the guaranteed-revert encoders were pinned.
- Two daemons sharing one statePath: last persist wins, the
  loser rescans from the older checkpoint before serving
  (freshness requires a poll), alerts may duplicate but not
  vanish. Single-instance remains an operator duty, as with the
  issuance log (pass 26).

## Tests

6 new cases (2 frontend_core, 2 reader_daemon, 1 per reader
core). Off-chain suite 171/171 PASS (was 165);
`node --check web/app.mjs`; local anvil smoke passed unchanged.
No contract code changed, forge results stand (113/113).

## Not done

Hosting choice (VPS/domain, proxy rate limits + security
headers, snapshot target) and the production key ceremony
remain CC decisions; no process running anywhere, page not yet
live-wallet tested, no token issued, no money spent, nothing
deployed to mainnet, nothing synced to GitHub this round
(pass 24–28 await sync).
