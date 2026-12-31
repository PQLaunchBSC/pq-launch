# Security review pass 33 — signer/request residuals, frontend_core residuals

Scope: `tools/permit_signer.mjs`, `tools/permit_request.mjs`,
`tools/frontend_core.mjs` (+ the request path in
`tools/permit_api.mjs` where it feeds them). Date: 2026-12-31.
No contract code changed. Every finding was reproduced before
fixing.

## 1. The page never recomputed launchParamsHash

`decodePermitIssueResponse` checked that the returned params match
the request and that `permit.launchParamsHash` is a non-zero
bytes32 — but never that the hash matches the params. The
signature binds the hash and Launchpad reverts unless it equals
`hashLaunchParams(params)`, so a mismatched hash is a
guaranteed-revert permit that passed page validation and was only
caught by the `eth_call` simulation — exactly the check a hostile
RPC can answer with fake success (the pass-23 threat model that
pinned `encodeLaunch`'s invariants). Reproduced: a response with
an arbitrary `0xcdcd…` hash decoded cleanly; the existing test
fixtures even carried fake hashes.

The decoder now recomputes the hash from the params (mirroring
`LaunchPermit.hashLaunchParams` / `launchParamsHash`, cross-pinned
by importing the signer's mirror in the test) and refuses a
mismatch before simulation. Same decoder: `logSeq` 0 accepted
(seqs start at 1), a null `expected` threw a raw TypeError, and a
supply outside the 1e30 issuance cap passed if it matched the
request.

## 2. Unauthenticated work before the caps could reject it

Three spots paid unbounded work on attacker-controlled input
before any length check:

- `POST /permits` converted `totalSupply` with `BigInt()` before
  the supply cap: a megabyte of digits (inside the body cap)
  converted first — quadratic — and only then failed. Digits are
  now capped at 78 (uint256 width) before conversion; longer
  stays a string and validation refuses it.
- Screening ran before parameter validation, so a megabyte
  name/symbol paid full NFKD skeletoning unauthenticated.
  Name/symbol UTF-16 length is now bounded by the policy caps
  before screening (400 instead of a screening verdict for
  inputs that could never be issued).
- `validateLaunchParams` trimmed and spread the name into a
  code-point array before its cap; `validateIssuanceNameSymbol`
  trimmed first too. Length is checked before trim/spread in
  both, mirroring `frontend_core` pass 28.

## 3. Silent-default and empty-history shapes in the signer core

- `validatePolicy` ignored unknown keys: `{ ...POLICY,
  permitTtlSecond: 60 }` silently kept the 24h TTL it meant to
  replace. Unknown policy fields now refuse, as the factories
  learned in pass 29.
- `validateLaunchParams` ignored unknown params fields, so a
  request carrying its own `chainId`/`permitAddress` — binding
  the signer chooses, not the requester — looked accepted while
  meaning nothing. Unknown fields refuse in the core instead of
  relying on the API whitelist.
- `IssuanceLog.entriesForLauncher(garbage)` returned `[]` (a
  history that looks empty, hiding any live permit from checks
  built on it) and `nextNonceFor(garbage)` answered 1 (a nonce
  restart). Both validate and fail closed; an exhausted nonce
  space refuses instead of returning uint256 max + 1, as does
  `nextNonce` in permit_request.
- `namePairHash(null, undefined)` hashed the empty-skeleton pair
  (every garbage pair collided on one reservation) and unbounded
  strings paid full skeletoning on the raw request path. Inputs
  are bounded to the policy ceilings.
- `consumedKey` String()-coerced unchecked fields, minting
  non-canonical keys that never match the reader's — silently
  freeing live slots, the failure the API's consumed-key regex
  catches downstream. Only canonical keys are minted now
  (nonce 0 stays legal, pass 23).
- `verifyIssuanceLog(entries, null)` threw a raw TypeError,
  breaking its never-throws contract; `IssuanceLog.fromJSONL`
  threw raw TypeError/SyntaxError on non-string/malformed input
  instead of the `invalid_log` refusal a broken chain gets.

## 4. Frontend issuance shapes lagged the signer

- `buildPermitRequest` accepted a zero launcher (the metadata
  hash builder already refused it) and neither builder rejected
  lone-surrogate names/symbols, so the page hashed and applied
  for permits the API could only refuse. Both mirror the signer
  now.
- `encodeLaunch` accepted supply above the 1e30 curve cap and
  bidi/lone-surrogate names — calldata for a launch that must
  revert or can never be listed, built at the last line before
  the wallet.
- `formatApiError` bounded the API message's length but not its
  content: bidi/control characters in a hostile API's message
  reordered the page log line it renders into. They are
  neutralized.
- Token-list decoder rendered padded/lone-surrogate names and
  zero token/creator/hash fields; wallet accounts accepted the
  zero address; takeover snapshot accepted out-of-uint64/uint256
  bigints the decoder would never produce. All fail closed.
- Null-argument destructuring (`encodeLaunch(null)`,
  `validateTakeoverSnapshot(null)`, …) threw raw TypeErrors
  instead of coded refusals; `short()` could itself throw on a
  null-prototype value or fully convert a giant bigint on the
  error path.

## Assessed, no change

- `screenTokenName` on a direct megabyte input still skeletons
  it; the production path is bounded by the API pre-check above,
  and launched-index/operator inputs are already capped.
- Permit expiry far in the future from the API: the signature
  binds it, params are request-matched, and the nonce is
  single-use, so a long expiry grants nothing extra.
- Name/symbol caps still differ by layer on purpose (issuance
  stricter than index/listing), as assessed in pass 23.

## Tests

4 new cases (permit_request, permit_signer, frontend_core,
permit_api) plus fixture hashes made real and one reader-daemon
fixture hand-built past the new `consumedKey` refusal.
Off-chain suite **190/190 PASS** (was 186); `node --check
web/app.mjs`; local anvil smoke passed unchanged. No contract
code changed, forge results stand (113/113).
