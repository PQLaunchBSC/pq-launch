# Security review pass 45 — wallet ownership proof (slot-burning closed)

Scope: new `tools/permit_ownership.mjs` (+ tests, test-only signer
helper), `tools/permit_api.mjs`, `tools/permit_http_server.mjs`
(comment), `web/app.mjs`. CC decided 2027-01-01: permit application
must prove launcher-address ownership (off-chain + frontend, no
contract change); the repeated-failed-proposal takeover delay is
accepted without a proposal bond. No contract code changed.

## Design

- EIP-712 `PermitRequest` struct binding every launch param
  (launcher, name, symbol, totalSupply, creator, metadataHash)
  plus a deadline, under a domain binding chainId + LaunchPermit
  address. Signed via `eth_signTypedData_v4`; verified by
  hand-rolled secp256k1 recovery (Jacobian, Shamir simultaneous
  mul, ~5 ms measured) — zero dependencies, same audit posture as
  `keccak.mjs`. Digest format pinned against Foundry
  `cast wallet sign --data` (and `--no-hash` over the computed
  digest) in `tools/permit_ownership.test.mjs`, so the encoding is
  verified against an external implementation.
- Mandatory, no opt-out flag: an option to disable it would reopen
  slot-burning by config typo (the silent-default class earlier
  passes removed). Verified before provider reads, screening, or
  signing; failure is 401 `ownership_proof_failed` and burns no
  slot, nonce, or name reservation.
- Stateless replay bound instead of a server challenge: deadline
  must lie in [now, now + 15 min] on the server clock (page sets
  now + 10 min). A captured proof therefore replays for at most
  ~15 minutes and only re-asks for the identical permit — 409
  while live, name pair reserved after consumption, deadline long
  past after the 24 h permit expiry. No challenge state to exhaust
  or desynchronize across restarts.
- Low-s enforced (no malleated twin), v restricted to 27/28 (0/1
  accepted as the same recovery id), r/s range-checked, non-residue
  x refused. The signature authorizes nothing on chain: no contract
  uses this EIP-712 domain and LaunchPermit verifies ML-DSA-65.

## Findings fixed during implementation review

1. **Deadline re-read after awaited providers.** The proof was
   verified against one clock reading, then issuance used a fresh
   clock after the provider reads — a slow reader could stretch a
   proof past its deadline, and a getter-backed body (direct
   callers) could present different deadlines to verification and
   to any later check. The deadline is captured once and its
   window re-checked on the issuance clock; a broken server clock
   is 503, never a 401 against the caller.
2. **Error precedence / unauthenticated work.** Params are now
   validated before the proof (cheap bounds before ECDSA recovery;
   malformed request = 400, not a screening verdict), and the proof
   before provider reads/screening (an unauthenticated caller
   cannot trigger chain-state reads or use screening as an oracle).
   `issuePermit` still re-validates inside the signer core.
3. **Recovery edge `beta = 0`.** `y = P - beta` produced the
   non-canonical coordinate P; reduced mod P now.
4. **Page flow.** Signing happens after the authority-pk fetch (a
   down pk endpoint costs no wallet popup), chain/account are
   re-asserted immediately before signing, and the page recovers
   the signer locally before POSTing so a wrong-account signature
   fails with a clear message instead of a server 401. The permit
   cache key stays the unsigned body, so retry/reuse semantics are
   unchanged; a cached permit needs no new signature.

## Assessed, no change / residuals

- **Contract wallets (EIP-1271)** cannot be verified by recovery;
  a contract-wallet launcher cannot apply until an RPC-backed
  check is added to the API. EIP-7702 delegated EOAs verify fine.
  Separate decision if demand appears.
- **Wallet support**: requires `eth_signTypedData_v4`. A wallet
  without it gets a clear "no permit was requested" error; no
  `personal_sign` fallback (a second verification path is more
  surface for a rare case).
- **DoS**: ~5 ms recovery inside the serialized POST queue (bound
  64, then 429). Per-IP limiting remains the reverse proxy's job
  and matters more now; cheap shape/deadline checks run first.
- **Phishing**: a lookalike site could ask for this exact typed
  data. The wallet shows the domain name and every field; worst
  outcome is the slot burn this proof gates — it cannot move funds
  or approve a spender.
- **Clock skew**: device clock off by more than ~5 minutes can
  earn `deadline_too_far`/`expired`; messages say to sign again /
  check the clock. `totalSupply` displays in the wallet as the raw
  integer, not whole tokens.
- **Deployment order**: API and frontend ship together. Old page +
  new API = 401 with instructions; new page + old API = 400
  unknown-field. `GET /health` reports `ownershipProofRequired`.
- Screening still runs after signing, so a screened name wastes
  one wallet popup (no slot). A pre-screen endpoint would fix the
  UX at the cost of an unauthenticated screening oracle; not now.
