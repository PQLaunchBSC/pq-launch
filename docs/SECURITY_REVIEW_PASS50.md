# Security review pass 50 — launch-contract fuzz / boundary sweep

Date: 2027-01-02 04:00 CST. Scope: the contracts pass 49 did not
randomize — `src/LaunchPermit.sol`, `src/Launchpad.sol`,
`src/TokenFactory.sol`, `src/Sstore2.sol` and
`src/PrecompileVerifier.sol` — under fuzzed and boundary inputs, at
the production parameters CC fixed (virtual reserve 5 BNB,
graduation 16 BNB, 85% of supply for sale, 1% buy / 1% sell tax,
70/30 creator/platform split, 35%-of-supply takeover bar; the
mainnet path in `script/Deploy.s.sol` pins exactly these values).
One finding was reproduced with a failing test before fixing; the
rest of the deliverable is the new coverage in
`test/FuzzLaunchContracts.t.sol`.

## Finding fixed

- Platform / LP-recipient identity collision with the launch system
  itself (low severity, deployer misconfiguration, no attacker
  path): the `TokenFactory` constructor checks `platform` and
  `lpRecipient` against the takeover, Pancake factory, WBNB,
  distributor deployer, the factory itself and each other (pass 6),
  and `createToken` checks them per launch against the distributor,
  curve, token and pair (pass 38) — but neither check could see the
  Launchpad, the `LaunchPermit` or the verifier, because the
  Launchpad does not exist when the factory is deployed and the
  permit/verifier are not factory constructor inputs. Wiring
  `platform` to any of those three would have let every launch
  succeed while the platform 30% of tax silently trapped in a
  contract with no withdrawal path; wiring `lpRecipient` there
  would likewise have locked graduation LP in a system contract
  instead of the intended burn/locker. `setLaunchpad` is the first
  point where all three addresses are known (the Launchpad names
  its permit, the permit names its verifier), so it now refuses
  both collisions with `InvalidParams`, failing closed with
  `WiringMismatch` if either getter is missing. Reproduced first:
  all six combinations (platform / LP recipient × verifier /
  permit / predicted Launchpad address) wired successfully before
  the fix and revert after it, with the factory left unwired.

## New coverage

21 new forge tests: 16 fuzz, 5 unit/boundary.

- LaunchPermit fuzz: expiry is inclusive at exactly `expiry` and
  dead one second later across the boundary neighbourhood;
  tampering with any single permit field (launcher, params hash,
  nonce, expiry) invalidates the signature and burns nothing, and
  the original permit still consumes afterwards; nonces are scoped
  per launcher and a burned (launcher, nonce) stays burned for
  every parameter set and expiry, including a fresh validly signed
  permit over the same nonce; any authority key blob whose hash is
  not the pin is refused before verification at any length; the
  params hash binds every field including name/symbol boundary
  shifts, and the digest binds chain id, deployment address and
  every permit field. Verifier failure modes fail closed without
  burning the nonce: any wrong selector, revert, empty / 2-byte /
  exactly-4-byte returndata, and a selector word with nonzero
  trailing bytes. The nonce is already marked during verification
  and `verify` is reached by STATICCALL (the interface is `view`),
  so a consumer re-entering `consumePermit` from inside
  verification cannot succeed and already observes the nonce as
  used, while the outer consume succeeds exactly once.
- Launchpad fuzz: parameter bounds classify exactly over the whole
  space — name 1..256 bytes, symbol 1..64 bytes, supply 2..1e30 —
  with rejected params burning no nonce and recording no token;
  caller/creator/launcher binding and the params-hash gate each
  revert with their own error, burn nothing, and the correctly
  bound launch still succeeds on the same nonce.
- TokenFactory fuzz: production wiring over the whole supply space
  (3..1e30) — `tokensForSale` is exactly
  floor(supply × 8500 / 10000), the LP reserve is the remainder,
  distributor carries 7000 bps and the right creator/platform/
  takeover, curve carries 5 BNB virtual / 16 BNB graduation, the
  pre-created pair is correctly ordered and empty, and the whole
  supply starts on the curve. Small-supply sweep at 85%: supply 2
  floors to 1 token for sale and is refused without burning the
  permit, every supply from 3 to 20 launches with at least 2 for
  sale and a non-zero LP reserve. Constructor classification over
  the whole config space (creator share, for-sale bps, virtual
  reserve, graduation threshold), with the exact valid edges and
  one-step-past edges pinned. Graduation seeding over supply and
  overshoot: the graduating buy refunds exactly the overshoot past
  16 BNB, seeding moves exactly the LP reserve and 16 BNB of WBNB
  into the pre-created pair, LP lands with the burn recipient,
  seeding before graduation reverts and seeding is exactly-once.
- Sstore2 fuzz: round-trip byte-equal over arbitrary content and
  length, pointer code is exactly STOP ++ data, a second write of
  the same data lands at a fresh pointer; the EIP-170 boundary is
  exact (24,575 data bytes fit, 24,576 revert `ChunkTooLarge`),
  empty data round-trips, and calling a data contract is a
  harmless STOP.
- PrecompileVerifier fuzz: the exact-length gate holds even with
  an active precompile that would answer 1 (no key/signature
  length other than 1,952 / 3,309 ever succeeds, so an expanded
  key is never truncated into the FIPS slot); returndata
  discipline is exact — success iff the call succeeds, returns
  exactly 32 bytes, and the word is exactly 1, with
  `precompileActive` tracking the 32-byte answer to empty input;
  input packing is exactly pk || digest || signature, and mutating
  any single byte of the three fields fails verification.

## Assessed, no change

- A verifier returning a clean selector word plus extra trailing
  words is accepted: the ABI decoder ignores returndata past the
  first word, and the verifier did return its success word. Every
  malformed shape that does not contain that clean word fails
  closed (pinned above). The verifier is a pinned system contract,
  not attacker-controlled input.
- Direct `consumePermit` by the launcher burns their own permit
  without minting. Only the launcher or the registered consumer
  can call it, so a front-runner cannot burn someone else's
  permit; self-burning is the launcher's own choice. There is no
  on-chain maximum permit validity: expiry is whatever the
  authority signed, and the 24h validity is enforced by the
  issuance layer, not the contract.
- `metadataHash` is bound into the signed params hash but has no
  on-chain counterpart to validate against; two launches differing
  only in metadata hash are distinct parameter sets, each needing
  its own signed permit. Duplicate-launch protection is per exact
  parameter set, as designed.
- Supply 2 passes the Launchpad floor but the factory refuses it
  at 85% for sale (1 token on the curve), atomically, with the
  permit nonce restored; the minimum viable supply at production
  parameters is 3. Name/symbol caps are byte caps, not code-point
  caps, and invalid UTF-8 is bound by the params hash like any
  other bytes; display screening stays in the issuance layer.
- Creator equal to platform or LP recipient is allowed and the
  split still sums to the balance. Creator equal to a system
  contract (Launchpad, permit, verifier, factory, takeover) is
  unreachable as a trap: the creator must personally call `launch`
  (creator == launcher == caller), and none of those contracts has
  a launch-calling path; a contract-wallet creator that can call
  is an intentional creator.
- Sstore2 `read` does not authenticate the pointer: codeless
  addresses revert `BadPointer`, and any contract's code reads
  back minus its first byte (pinned). Callers must pin the
  expected hash before trusting the bytes, as the stored-key test
  does. Sstore2 is not wired into the production launch path (the
  authority key still travels in calldata); BNB sent to a data
  contract would trap there, but nothing in the system sends it
  any.
- The precompile adapter remains the optional path, not route B.
  `precompileActive` checks only that empty input answers 32
  bytes; `verify` itself is stricter (exactly 32 bytes, word
  exactly 1), so a misbehaving precompile cannot turn the active
  probe into a false verification.
- Factory constructor space beyond production values (creator
  share 0 or 10,000, for-sale 1 or 9,999 bps, virtual/threshold up
  to 1,000,000 BNB) is accepted by design for testnet
  experimentation; the mainnet deploy path pins CC's parameters
  and warns on testnet divergence.

## Residuals

- Fuzzing the permit path uses the mock signature-equals-digest
  verifier; the real ML-DSA-65 verifier is covered by the E2E
  fixture suite and the anvil smoke, not by randomized signatures.
  A randomized invalid-signature campaign against the vendored
  verifier would be a separate, slower pass.
- Graduation seeding is fuzzed against mock Pancake pair/factory/
  WBNB, not the real PancakeSwap contracts; the known
  donation-plus-`sync()` opening-price skew documented on the
  curve remains accepted, and real-pair behaviour stays a
  Chapel/mainnet verification item.
- Sstore2 and the precompile adapter are not production-wired;
  their coverage pins the library/adapter contracts only.
- Live-wallet smoke (ownership signature + buy/sell + takeover
  load/vote + launch once the API is hosted) still needs CC, as in
  earlier passes.

## Tests

21 new forge tests in `test/FuzzLaunchContracts.t.sol`. Forge
**151/151 PASS** (was 130); off-chain **253 pass + 1 skipped /
254** (unchanged); `node --check web/app.mjs`; local anvil smoke
passed (`SMOKE OK`, replay reverted `NonceAlreadyUsed`). A deeper
run of the new file only also passed at 1024 fuzz runs per fuzz
test. No token issued, no money spent, nothing deployed to
mainnet, nothing synced to GitHub this round (pass 46-50 await
sync, awaiting CC approval; PLAN.md mainnet platform address
still uncommitted locally and excluded from the sync batch).
