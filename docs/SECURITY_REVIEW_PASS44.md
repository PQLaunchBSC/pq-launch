# Security review pass 44 — operator_input residuals, chapel_e2e/gen-script tooling residuals

Scope: `tools/operator_input.mjs`, `tools/chapel_e2e_launch.mjs`,
`tools/gen_permit_sig.mjs`, `tools/gen_e2e_vector.mjs`,
`tools/gen_wire_fixture.py`, `tools/check_precompile_chapel.mjs`
(+ `tools/operator_input.test.mjs`). Every finding reproduced before
fixing. No contract code changed. All of these scripts sign only with
the PUBLIC fixed test seed; the risk class is dead/misleading test
artifacts and silently re-pinned fixtures, not production keys.

## operator_input findings fixed

1. **`operatorWordHex` coerced its value.** `BigInt(value)` meant
   `''` encoded as word 0, `'0x10'`, `true`, and `{valueOf: () => 5n}`
   all encoded silently, and `null`/`1.5` threw raw
   `TypeError`/`RangeError`. Only a bigint or an exact safe-integer
   number is accepted now; everything else fails with the field name.
2. **`classifyPrecompileProbe` trusted entry shape.** A non-array
   input threw raw (`results.filter is not a function`); a malformed
   entry (string, number, missing fields) read as an ordinary
   inconclusive answer and only counted against confirmation by
   accident of `undefined !== one`. Malformed entries now count as
   contradictions explicitly — a confirming endpoint beside one reads
   `conflicting`, never `confirmed` — and hex answers are
   case-normalized (uppercase RPC digits still classify).
3. **`parseOperatorUint` length/options/default edges.** A huge digit
   string was fed to `BigInt()` before the range check (CPU burn from
   env), a `null` options bag threw a raw destructure `TypeError`,
   and numeric defaults were rejected even when exact. Length is
   capped at 16 digits before conversion, bad options fail with the
   field name, and safe-integer number/bigint defaults are accepted.

## Gen-script / chapel_e2e findings fixed

4. **`deployments/chapel.json` was shape-trusted.** A missing or
   mistyped field crashed `chapel_e2e_launch` with raw errors
   (`BigInt(undefined)`, `undefined.toLowerCase()`,
   `SyntaxError: Cannot convert 97.0`), and `authorityPkHash` had no
   format check. New `validateChapelDeployment` in `operator_input`
   validates chainId, both stack addresses, and the 32-byte hash up
   front, naming the bad field, and returns the normalized hash.
5. **Dead permits were signed happily.** `gen_permit_sig` accepted an
   already-expired `EXPIRY` (reproduced with `EXPIRY=1`) and a
   `LAUNCHER` equal to the permit contract; `chapel_e2e_launch`
   accepted the launchpad/permit contract itself as launcher. A
   contract can never be `msg.sender` for its own launch, so these
   only mint dead artifacts. Both refuse now (`refuseSameAddress`,
   future-expiry check).
6. **Fixture hash comparison was case-sensitive and shape-blind.**
   In `gen_permit_sig` and `check_precompile_chapel`, an
   uppercase-but-valid pinned `authorityPkHash` read as "vendored
   signer drifted" (chapel_e2e already lowercased). Both now
   shape-check first and compare case-insensitively; blob/signature
   sizes (38,112 / 3,309) are pinned in `gen_permit_sig` and
   `gen_e2e_vector` before anything is printed or written, so a
   drifted signer cannot be re-pinned by `--force`.
7. **`gen_wire_fixture.py` guards were `assert`s and it overwrote
   unconditionally.** `python3 -O` strips asserts, silently removing
   the pk/blob length and independent-expander checks while still
   writing the fixture; and unlike `gen_e2e_vector` (pass 37) it had
   no byte-identical/`--force` re-pin guard. Explicit `check()`s
   replace every assert, hex fields are prefix/length-validated
   (the old `[2:]` slicing trusted the `0x`), argv is validated, the
   node subprocess has a 60s timeout, and regeneration must be
   byte-identical or `--force`. `gen_e2e_vector` and the wire script
   also refuse to write through a symlink at the fixture path.
8. **Precompile probe trusted RPC framing.** `check_precompile_chapel`
   accepted any JSON body of any size and never checked the JSON-RPC
   `id`, so a mismatched/oversized response could feed the verdict.
   Bodies are capped at 64 KiB before parsing and `id` must match
   the request.

## Assessed, no change

- `parseOperatorAddress` returning mixed-case input as-is (same
  address; EIP-55 checksum case is display-only here).
- Probe `empty` field not gating `confirmed` (valid-verify +
  tampered-reject on every endpoint is the proof; empty-input
  behavior is diagnostic).
- RPC redirect following in the probe (hardcoded HTTPS endpoints,
  public test vector only, no secrets in the request).
- Chapel calldata output path being operator-chosen (already
  `wx` + `0600`, pass 37).

## Tests

5 new off-chain cases in `tools/operator_input.test.mjs` (word
coercion, uint hardening, malformed probe entries, chapel record
validation, source pins for the gen-script guards). Verified live:
`gen_e2e_vector` and `python3 -O gen_wire_fixture.py` regenerate
byte-identical fixtures (no git diff), expired/self-launcher permits
refuse before signing, launcher == launchpad refuses with no output
file. Forge **116/116 PASS** (unchanged); off-chain **232 pass +
1 skipped / 233** (was 227 + 1 / 228); `node --check` on all touched
scripts; local anvil smoke passed (`SMOKE OK`, consume gas 1,366,530).
