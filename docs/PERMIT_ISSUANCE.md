# Permit Issuance Design (item 2, started 2026-12-27)

Status: design + key-free request validation + signer core + name
screening + wallet ownership proof + lost-201 permit recovery implemented
(`tools/permit_request.mjs`, `tools/permit_signer.mjs`,
`tools/name_screening.mjs`, `tools/permit_ownership.mjs`). CC decided the issuance model 2026-12-27:
open application + rate limits (24h TTL, max 1 live permit per address,
max 3 per address per day); paid issuance may come later.
The full stack is deployed on Chapel testnet only (public test
authority key; `deployments/chapel.json`); nothing signs production
permits and nothing is deployed to mainnet. The final production
key ceremony, custody, and hosting remain CC's calls. Decisions
marked **[CC]** below are the ones still open; the issuance model
itself (open application + rate limits) was decided 2026-12-27.

## What a permit is, and what issuance must guarantee

`LaunchPermit` pins `keccak256(authorityPk)` on chain; a permit is an
ML-DSA-65 signature over a digest binding chainId + contract + launcher
+ launchParamsHash + nonce + expiry. On chain, enforcement is only:
signature valid, not expired, (launcher, nonce) unused, caller is the
launcher or the registered Launchpad. Everything else — who may get a
permit, how often, with what parameters — is issuance policy and lives
off chain, where it can change without a redeploy. The flip side:
**whoever holds the authority secret key can authorize any launch.**
Key custody is therefore the whole security model of the gate; the
contracts cannot distinguish a legitimate signature from a stolen-key
signature.

## Key custody options

The secret is a 32-byte ML-DSA-65 seed (keygen is deterministic from
it). Options, weakest to strongest:

1. **Hot key on the signer server** (seed in a secrets manager / env).
   Simplest, fully automatable; a server compromise = unlimited forged
   permits until redeploy with a new pin. Only acceptable if issuance
   is meant to be permissionless-but-rate-limited anyway.
2. **Offline seed + manual/batch signing** (air-gapped machine or
   hardware wallet-style flow; requests queued, signed in batches).
   Strong custody, but launches wait for a human/batch window — kills
   the instant-launch UX meme launchpads live on.
3. **Threshold / split custody**: seed split via Shamir secret sharing
   (e.g. 2-of-3 across CC + two offline locations) for recovery, with
   one operational copy on the signer. Protects against loss, not
   against signer compromise.
4. **HSM/KMS**: as of 2026, mainstream cloud KMS/HSM support for ML-DSA
   signing is still limited/emerging; do not assume it exists — verify
   per provider before designing around it. **[verify when building]**

Rotation reality (already in LAUNCHPAD_DESIGN.md): `authorityPkHash` is
immutable; rotating means redeploying LaunchPermit + Launchpad +
TokenFactory wiring, and all outstanding permits die with the old
contract address binding. There is no on-chain revocation list, so
short permit TTL (below) is the revocation mechanism.

Recommendation to CC: option 1 or 3 for launch velocity, with the seed
generated offline, backed up split (Shamir 2-of-3), and the signer
treated as compromisable — meaning issuance policy (below) plus public
issuance logging are what bound the damage, and a redeploy runbook is
written before mainnet. **[CC]**

## Issuance rules (implemented in tools/permit_request.mjs)

Defaults are proposals, not contract presets. **[CC to confirm values]**

- Permit TTL 24h from issuance (short bearer window; no revocation).
- At most one live (unexpired, unconsumed) permit per launcher.
- At most 3 permits per launcher per rolling 24h (consumed ones count).
- Nonces strictly increase per launcher, never reused.
- Params validated exactly as hashed: name ≤ 64 chars, symbol ≤ 16,
  no leading/trailing whitespace, no control/invisible/bidi characters
  (impersonation floor — not a trademark review), totalSupply within
  1..1e30 (the BondingCurve cap), creator == launcher (Launchpad
  enforces it on chain; signing anything else issues a dead permit),
  metadataHash non-zero (metadata pinned before signing, so what was
  reviewed is what launches).

Still open, not in the validator:

- **Who may request**: decided 2026-12-27 — open to anyone, rate
  limits only; paid issuance may be added later. The slot-burning
  residual (requesting permits for someone else's address to burn
  their 1-live slot / daily budget) was closed by CC's 2027-01-01
  decision: every application must carry a wallet ownership proof
  (below). The repeated-failed-proposal takeover delay was decided
  the same day in the other direction: no proposal bond for now,
  the delay risk is accepted.
- **Sybil resistance**: per-address limits are weak against fresh
  addresses. Real anti-spam needs a cost (fee/stake) or identity
  (allowlist/social proof). Rate limits alone only stop accidents.
- **Name/symbol screening** (implemented 2026-12-27,
  `tools/name_screening.mjs`): skeleton normalization (case, accents,
  spacing/punctuation, leetspeak) then exact reserved-identity matches
  (platform + Binance/BNB Chain/PancakeSwap/major assets & stablecoins),
  protected-brand containment in name and symbol, and duplicate
  normalized (name, symbol) pairs vs the launched-token index the API
  supplies. Same name alone or same symbol alone is allowed. Pass 10
  (2026-12-29) added Cyrillic/Greek homoglyph folding, visual-digraph
  folding (rn->m, vv->w), and non-Latin name support; pass 19
  (2026-12-30) added Latin small-capital folding, impersonation-affix
  variants of reserved identities ("BTC Official"), and — the
  freshness half — pending-permit pair reservation (below); see
  docs/SECURITY_REVIEW_PASS10.md and docs/SECURITY_REVIEW_PASS19.md.
- **Metadata review**: metadataHash pins content, but who checks the
  content (image/links) before signing, and where is it hosted so the
  hash stays resolvable?

## Signer core (built 2026-12-27; service wiring landed 2026-12-30)

`tools/permit_signer.mjs` implements the signer core with signing as an
injected function, so no key material exists in the module and tests run
with a fake signer:

- **Never signs a caller-supplied digest.** The digest is recomputed
  from validated params + chainId + LaunchPermit address, mirroring
  `hashLaunchParams` / `permitDigest` word for word (cross-checked
  against Foundry `cast abi-encode` + `cast keccak` fixed vectors).
  A request carrying its own digest/signature/nonce/expiry is rejected.
  Digest recomputation uses a dependency-free pure-JS keccak-256
  (`tools/keccak.mjs`, known-answer tested incl. multi-block input);
  Node's crypto sha3-256 would give wrong hashes (different padding).
- **Hash-chained public issuance log.** Every issued permit is appended
  (seq, chainId, permitAddress, issuedAt, launcher, nonce, expiry,
  params hash, name-pair hash, digest — never the signature, never
  the name itself) before the signature is
  returned; entries are namespaced by (chainId, permitAddress) inside
  the entry hash, because rotation redeploys LaunchPermit and nonces
  restart at 1 on the new contract (live-permit slot and nonce
  sequence are per deployment; the rolling daily cap still counts
  across deployments so rotation cannot reset the anti-spam budget); each entry hashes
  the previous entry's hash, so rewriting history is detectable
  (`verifyIssuanceLog`). A forged-permit launch from a compromised key
  then shows up as a launch with no matching log entry. The production
  persistence layer must durably write (and publish) the entry before
  releasing the signature — the core appends first, but only the caller
  can make that append durable.
- **Policy history comes from the log itself**, merged with consumed
  namespaced `consumedKey(chainId, permitAddress, launcher, nonce)`
  keys read from on-chain `PermitConsumed` events, so
  a stale external history cannot slip a second live permit through.
  Signer failure logs nothing and burns no nonce.

Wallet ownership proof landed 2027-01-01
(`tools/permit_ownership.mjs`, zero-dependency EIP-712 + secp256k1
recovery): `POST /permits` requires `ownershipDeadline` +
`ownershipSignature`, an `eth_signTypedData_v4` signature by the
launcher wallet over a `PermitRequest` struct binding every launch
param (launcher, name, symbol, totalSupply, creator, metadataHash)
plus the deadline, under a domain binding chainId + LaunchPermit
address. The API verifies it before any provider read, screening,
or signing — a failed proof is 401 `ownership_proof_failed` and
burns no slot, nonce, or name reservation; there is no opt-out
flag. The server accepts a deadline only within
[now, now + 15 min] on its own clock (the page sets now + 10 min),
so a captured proof replays for at most ~15 minutes and only ever
re-asks for the identical permit (409 while live, name pair
reserved after consumption, deadline long past after expiry). The
signature authorizes nothing on chain — no contract uses this
EIP-712 domain. EOA launchers only: a contract wallet (EIP-1271)
cannot be verified by recovery and would need an RPC check in the
API, a separate decision. The digest format is pinned against a
Foundry `cast wallet sign --data` vector in
`tools/permit_ownership.test.mjs`; review notes in
`docs/SECURITY_REVIEW_PASS45.md`. API and frontend must deploy
together: an old page gets 401, a new page against an old API gets
400 unknown-field.

Lost-201 recovery (`POST /permits/recover`, `tools/permit_api.mjs`):
a 201 can be lost in transit after issuance — the permit is live
and the log entry stands, but the holder never saw the signature,
and re-applying only earns 409 `live_permit_exists`. Recovery
takes the same body shape as issuance (same unknown-field and
query rejection) but the ownership proof is purpose-separated: it
signs a `PermitRecovery` struct instead of `PermitRequest` (same
fields, same EIP-712 domain, different primary type), so an
issuance proof cannot extract a signature and a recovery proof
cannot mint a permit. The handler flushes any persist backlog
first (503 while the disk is down, before the proof is touched),
verifies the fresh recovery proof, then reads only the
consumed-nonce set — screening and the launched index are
deliberately not consulted, since the permit passed screening at
issuance and an index outage must not strand it — fail-closed
(503) if that provider throws or returns malformed keys. It
selects the launcher's log entry in this namespace
(chainId + permitAddress) whose recomputed `launchParamsHash`
matches the proven params, with expiry >= now (inclusive, as on
chain) and not consumed; no match — wrong params, expired,
consumed, or another namespace — is one generic 404
`permit_not_recoverable`, and more than one live match (a log
state issuance cannot produce) is 503 rather than a guess. The
permit digest is recomputed from the entry's fields and must
equal the stored digest before anything is signed, so recovery
is never a sign-this-digest oracle for a tampered entry; the
entry is then persisted (the store's idempotent re-persist;
failure withholds the signature with 503), the proof deadline
and permit expiry are re-checked after those awaits, and the
stored digest is re-signed. The reply is 200 with the 201 body
verbatim plus `recovered: true` — same nonce, expiry, digest,
and log seq. Recovery appends nothing and moves no quota: the
daily cap and live slot count exactly the original issuance.
Recovery proofs are single-use: the proof hash is claimed in
memory immediately before signing and pruned at the proof
deadline, so a captured proof cannot be replayed to extract the
signature twice (the v 0/1 vs 27/28 representations claim the
same slot); a proof that never reaches signing (404/503) is not
burned and may be retried within its 15-minute window. Over HTTP
it shares the serialized bounded issuance queue and the JSON
content-type checks with `POST /permits`; other methods on the
route are 405.

Request API skeleton landed 2026-12-27 (`tools/permit_api.mjs`,
framework-free, key-free): `POST /permits` runs name screening
(reserved/brand/duplicate against the injected launched-token index,
plus pending-permit pair reservation against this deployment's log
entries' `namePairHash` — pass 19: the index only reflects finalized
launches, so without reservation two permits for one pair issued
before either launched would both launch as copycats; a consumed
permit reserves its pair permanently, an unconsumed one until
expiry + 1h finality grace, and the holder's own live permit still
answers 409)
before validation + rate limits + signing, rejects unknown body
fields, and refuses issuance with 503 if the consumed-nonce or
launched-index providers fail or return malformed data (fail-closed,
never guess chain state);
`GET /permits/log` serves the public hash-chained log (no signatures;
only the durably persisted prefix — pass 10), paged by
`?after=<seq>&limit=<n>` (default 1000, max 5000, `count` +
`nextAfter` cursor; snapshots remain the bulk-mirroring channel),
`GET /health` reports namespace + log validity (verdict cached by log
length + tip hash, re-verified only when the log grows). Signer, log,
consumed set, launched index, and clock are all injected.

HTTP adapter + service wiring landed 2026-12-28
(`tools/permit_http_server.mjs`, node:http, no dependencies):
`createPermitService` is the one production wiring — durable log store
-> API with write-before-release persist -> HTTP termination — and it
refuses to start without real `getConsumed`/`getLaunched` readers, so
the skeleton's empty local-dev defaults can never silently serve
production. `POST /permits` is serialized through a queue so durable
persist order always matches log order under concurrency; bodies are
capped at 16 KiB, must be `application/json`, and malformed/oversized
bodies never reach the API (draining stops at cap + 1 MiB, then the
socket is cut). Responses are JSON with `nosniff` + `no-store` and
wide-open CORS (`access-control-allow-origin: *`, preflight answered
by the adapter) so the cross-origin static frontend can call the API;
safe because the API holds no cookies or ambient credentials —
issuance requires the launcher wallet's ownership proof over the
exact request, which a cross-origin caller cannot forge. No TLS
in-process (terminate at a reverse proxy); per-IP rate limiting on `POST /permits` is likewise the
proxy's job, since only it knows whether `X-Forwarded-For` is
trustworthy (security review pass 9).

Log persistence landed 2026-12-28 (`tools/issuance_log_store.mjs`):
JSONL on disk, `persist(entry)` appends the single new line and fsyncs
file + directory, and the API awaits it before the 201 reply carries
the signature (write-before-release; a persist failure withholds the
signature with 503 while the in-memory entry burns the nonce).
Opening an existing file re-verifies the full hash chain and refuses
a broken one; a torn final line (crash mid-append, never fsynced,
signature never released) is truncated, while newline-terminated
corruption aborts the open. The public snapshot format is
`{ format: "pqlaunch-issuance-log", version: 1, count, headHash,
entries }`, verifiable offline via `verifyPublicSnapshot` (exact
envelope since pass 19: extra top-level fields are rejected, as
entry fields already were). `store.publishSnapshot(path)` publishes
atomically (temp file + fsync + rename + directory fsync; mode
0644 subject to umask, since the snapshot is the public log), so a
mirror never reads a torn snapshot. Republishing an unchanged
snapshot is a no-op while the file the store wrote is still in
place (pass 32; a deleted/replaced snapshot republishes, and a
rewrite is forced after 60 skips), so the periodic publisher does
not rewrite the whole history every interval. Verification does not prove
freshness — an old prefix snapshot verifies forever, so mirrors must
compare `count`/`headHash` against the latest anchor seen and refuse
rollback. Choosing where snapshots are published (repo / object
storage / IPFS) is still open.

Launched-token index core landed 2026-12-28
(`tools/launched_token_index.mjs`, pure/key-free): strict decoding of
`Launchpad.Launched` logs, strict ABI-string decoding of token
`name()`/`symbol()` eth_call returns (neither launch event carries
name/symbol), and index building for the duplicate screen that aborts
on missing metadata or duplicate token/params hash instead of serving
an incomplete index. Reconciling finalized launches against the
issuance log is a second compromise alarm next to `PermitConsumed`.

Reader polling daemon landed 2026-12-28 (`tools/reader_daemon.mjs`,
zero dependencies): the RPC wiring for both cores, per
`docs/CONSUMED_NONCE_READER.md`. Every poll checks each provider's
chain id and finalized head hash (disagreement pauses issuance and
alerts), scans bounded `eth_getLogs` ranges from the persisted
checkpoint (range errors halve, never retry identically), reads new
tokens' `name()`/`symbol()` via `eth_call`, reconciles both event
streams against the issuance log (compromise alarms are delivered
at-least-once across restarts: the dedupe key is recorded only after
the alert handler accepts, so handler failures retry instead of
losing the alarm; pass 9), and persists state atomically
(temp-then-rename + fsync) before exposing it. `getConsumed`/`getLaunched` throw until
a finalized scan completes and again past the staleness bound —
applied to both the scan time and the finalized block's own
timestamp, with hash+timestamp agreement across providers, so
providers stuck on an old head pause issuance even though every
poll succeeds (pass 20; the bound must exceed the confirmation
lag) — so the API's 503 fail-closed path covers a stale reader. Checkpoint
reorgs walk back through the last 128 stored checkpoints, drop
orphaned events (fired alarms stay fired), and rescan; deeper than
that pauses for an operator state reset. Defaults are the document's
proposals (15 confirmations, 5-minute staleness), both parameters.
Composition: pass `getConsumed: () => daemon.getConsumed()` and
`getLaunched: () => daemon.getLaunched()` to `createPermitService`,
and give the daemon `getLogEntries: () => service.store.log.entries`
(closure resolved after wiring). No reader process is running yet;
alert delivery channel and provider set are ops/CC calls.

Authority public-key serving landed 2026-12-28: `GET /authority-pk`
returns the expanded 38,112-byte ML-DSA-65 blob (public data;
`Launchpad.launch` needs it all as calldata) with its pinned hash.
`authorityPk` + `authorityPkHash` are injected as a pair into
`createPermitApi` / `createPermitService`; startup refuses a blob
that is the wrong length or does not hash to the pinned value, the
served hex is precomputed from a private copy, and an unconfigured
service answers 503 `authority_pk_unavailable` (health reports
`authorityPkConfigured`). The page side re-verifies against the
on-chain hash via `decodeAuthorityPkResponse` in
`tools/frontend_core.mjs` and never trusts the response's own hash
field as the expected value, so hosting stays untrusted.

Token listing landed 2026-12-29: `GET /tokens` serves the same
fail-closed launched index the duplicate-name screen reads (name,
symbol, token, creator, params hash, nonce, block, tx), namespaced
by chainId + permitAddress. Paged since pass 18 (2026-12-30):
`?after=<n>&limit=<n>` (default 500, max 1000) with `count` +
`nextAfter` cursor, like the public log; duplicate page parameters
are 400. A malformed or unavailable index answers 503
`upstream_unavailable`, never a partial listing. The page validates
each response against its own deployment config via
`decodeTokenListResponse` (count/nextAfter must agree with the
requested page; duplicates rejected) and walks pages with
`collectTokenPages`, which rejects a count that moves mid-walk and
reports truncation past the 5,000-entry render cap explicitly.
Name/symbol render via textContent only — they are
attacker-controlled.

Production entrypoint landed 2026-12-30
(`tools/permit_service_main.mjs`, pass 21): the one composition of
reader daemon + durable log + API + HTTP adapter + ML-DSA-65 signer,
configured only via `PQ_*` env vars. Startup refuses unknown `PQ_*`
names, chains other than 97/31337/56 (56 needs
`PQ_ALLOW_MAINNET=1`), the public test seed
without `PQ_ALLOW_TEST_SEED=1` (and on mainnet unconditionally), a
seed file that is a symlink or group/other-readable, a seed whose
derived authority pk does not hash to `PQ_AUTHORITY_PK_HASH`,
plaintext or duplicate RPC URLs (duplicates judged after URL
normalization), zero confirmations, seed/log/state/snapshot paths
that resolve to (or alias) the same file, a non-loopback bind
without `PQ_ALLOW_PUBLIC_BIND=1`, and a staleness bound too tight for
the freshness gate to ever open. Alerts go to stderr plus an
optional webhook (failure retries via the daemon's at-least-once
delivery); snapshots publish periodically when configured;
SIGTERM/SIGINT shut down gracefully. Run:
`PQ_CHAIN_ID=97 PQ_PERMIT_ADDRESS=... PQ_LAUNCHPAD_ADDRESS=...
PQ_AUTHORITY_PK_HASH=... PQ_START_BLOCK=... PQ_RPC_URLS=https://...
PQ_SEED_FILE=... PQ_LOG_PATH=... PQ_STATE_PATH=...
node tools/permit_service_main.mjs` (loopback bind by default;
TLS/per-IP limits at the reverse proxy).

Still to build around it, after CC's calls: metadata review/hosting
and snapshot publication hosting.

## Not done / not decided

- No final production authority key is pinned on mainnet; the Chapel
  test seed remains public and test-only. Custody option and hosting
  await CC. **[CC]**
- Issuance model (open + rate limits) and policy values (24h TTL,
  1 live, 3/day) were decided 2026-12-27 and are implemented;
  metadata review/hosting and snapshot publication hosting are the
  remaining build items, after CC's calls.
  The redeploy/rotation runbook is drafted key-free in
  `docs/ROTATION_RUNBOOK.md` (2026-12-27); signer log namespacing by
  (chainId, permitAddress) landed 2026-12-27 (pre-namespacing log
  entries are rejected by `verifyIssuanceLog`, not reinterpreted —
  no production log exists yet).
