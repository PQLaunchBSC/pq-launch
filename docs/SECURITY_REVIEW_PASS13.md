# Security review pass 13 — permit API request parsing + config/deployments consistency

Date: 2026-12-30 00:00 CST. Scope: `tools/permit_api.mjs`,
`tools/permit_http_server.mjs`, `tools/permit_request.mjs` (request
parsing: type confusion, oversized/nested JSON, duplicate keys, number
precision, address case/checksum, unknown fields, Content-Type), plus
`deployments/chapel.json` vs `web/config.mjs` vs hardcoded constants in
`tools/` and `script/Deploy.s.sol` (testnet/mainnet confusion). Every
finding reproduced before fixing.

## Findings fixed

1. **Invalid UTF-8 body silently mangled, then signed.** The HTTP
   adapter decoded bodies with `Buffer.toString('utf8')`, which
   substitutes U+FFFD for invalid bytes: a name containing `0xFF` was
   issued a permit (201) for a different name than the caller sent.
   Fix: strict `TextDecoder('utf-8', { fatal: true })`; invalid UTF-8
   is 400 `invalid_json`, nothing issued.
2. **Lone surrogates in name/symbol accepted.** JSON can carry
   `"\ud800"`; it has no UTF-8 encoding, so the params hash bound the
   U+FFFD-substituted name and distinct inputs collapsed to the same
   signed name. Fix: `validateLaunchParams` rejects unpaired
   surrogates in name/symbol (well-formed astral characters still
   pass).
3. **Duplicate JSON keys silently last-wins.** `{"name":"Binance",
   "name":"Quantum Cat"}` passed screening on the last value; any
   first-wins layer in front (proxy, WAF, audit log) would see a
   different request than the one screened and signed. Fix: the HTTP
   adapter rejects duplicate top-level keys (compared after escape
   decoding, so `"na\u006de"` duplicates `"name"`) with 400. Nested
   values need no scan — the API type-rejects them anyway.
4. **Bad EIP-55 checksums accepted.** A mixed-case creator/launcher
   with a corrupted checksum (transcription error) was issued a
   permit bound to an address nobody can launch from, burning the
   live slot + daily budget. Fix: `hasValidAddressChecksum` in
   `permit_request.mjs` (all-lower/all-upper carry no checksum and
   stay accepted; wallets always emit valid checksums), enforced for
   creator/launcher and for the configured `permitAddress` in
   `issuePermit`.
5. **API startup validated nothing about its namespace.**
   `createPermitApi({ chainId: '97', permitAddress: 'not-an-address' })`
   started and `/health` reported `ok: true` for a namespace no permit
   could be issued in — and a wrong-chain namespace would have looked
   equally healthy. A mistyped `screening.extraReserved` (string
   instead of array) threw uncaught out of `handle()` on the first
   request. Fix: startup `TypeError` on non-integer/non-positive
   chainId, malformed/zero/bad-checksum permitAddress, non-function
   injections, and non-string-array screening lists; the permit
   address is normalized once and used in every response. Unknown-
   field errors also no longer echo the full attacker-controlled
   field name (truncated at 64 chars).
6. **Deploy script only gated BSC mainnet.** `script/Deploy.s.sol`
   refused chainId 56 without `ALLOW_MAINNET=1` but would deploy the
   whole stack to any other live chain a mistyped `--rpc-url` pointed
   at (e.g. Ethereum mainnet, real funds). Fix: chain allowlist —
   Chapel 97 and anvil 31337 by default, 56 only with
   `ALLOW_MAINNET=1`, everything else refused before broadcasting.
7. **Config consistency test gaps (drift would not be caught).**
   `web/config.mjs` vs `deployments/chapel.json` was already locked by
   test, but the hardcoded `CHAIN_ID`/`PERMIT_ADDRESS`/`LAUNCHPAD` in
   `tools/chapel_e2e_launch.mjs` and the economics/address sanity of
   the Chapel record itself were tied to nothing: a redeploy updating
   the record + web config would leave the e2e script silently
   signing for the old stack. Fix: `tools/web_config.test.mjs` now
   pins the e2e constants to the record, the record's economics to
   CC's parameters (5 BNB virtual / 16 BNB graduation / 8500 bps for
   sale / 7000 bps creator / LP to `0x…dEaD`, chainId 97 testnet),
   and every recorded deployment address to distinct, non-zero, and
   EIP-55-checksum-valid (all currently are).

## Assessed, no change

- `totalSupply` as a JSON number is rejected (must be a decimal
  string → BigInt), so no float-precision path exists; `+1`, `1e3`,
  `0x10`, whitespace forms all fail the digit regex and then the
  bigint check. Leading zeros canonicalize in the response.
- Deeply nested JSON (~7,000 levels inside the 16 KiB cap) parses and
  is type-rejected by screening/validation; no crash, cap bounds it.
- Unknown fields (incl. `__proto__`, `digest`, `nonce`) are rejected
  before any spread/merge; Content-Type must be exactly
  `application/json` (parameters allowed, duplicates joined by Node
  fail the check); gzip/charset tricks fail closed at parse.
- `/permits/log` paging: non-integer/negative/oversized `after` is
  400, `limit` clamps to 1..5000, duplicate query params take the
  first value consistently.
- Open application means anyone can request a permit naming someone
  else's launcher and burn that address's live slot (24h) / daily
  budget. That is inherent to CC's decided model (open application +
  per-address rate limits, no ownership proof); closing it needs a
  policy change (wallet-signature proof or fee), not a parser fix.
  Flagged for CC, unchanged.
- `deployments/chapel.json` does not record the factory's
  platform/Pancake-factory/WBNB addresses, so those cannot be
  cross-checked from the repo. Values were not invented here; record
  them at the next redeploy (the deploy script logs them).

## Tests

7 new cases (lone surrogate, EIP-55 checksum, API startup validation,
unknown-field truncation, invalid UTF-8 + duplicate keys incl.
escaped spelling + scanner robustness, e2e-script/record consistency,
record economics/address sanity). Off-chain suite **112/112 PASS**
(was 105), isolated copy of `tools/`+`web/`+`deployments/`.
`script/Deploy.s.sol` changed, so `forge build` + `forge test` run:
**112/112 PASS**.

## Not done

Permit API hosting (incl. proxy per-IP rate limits), authority key
ceremony with CC, Chapel stack still pre-pass-3..7 bytecode, page not
yet live-wallet tested, nothing deployed, no token issued, no money
spent. Pass 9 + 10 + 11 + 12 + 13 await GitHub sync; PLAN.md's
mainnet platform address still uncommitted locally.
