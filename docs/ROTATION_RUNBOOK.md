# Authority Key Rotation and Compromise Runbook

Status: drafted 2026-12-27, key-free. The stack is deployed on Chapel
testnet only (public test authority key); no mainnet stack exists, no
final production key is pinned, and the custody option in
`docs/PERMIT_ISSUANCE.md` is still CC's call. This runbook is written before mainnet so rotation is a
checklist, not an improvisation. Mainnet deployment and any use of
`ALLOW_MAINNET=1` require CC's explicit approval.

## Why rotation means redeployment

`LaunchPermit.authorityPkHash` is immutable, and every wiring step is
one-time and irreversible (`permit.setConsumer`, `factory.setLaunchpad`,
`takeover.setFactory`). There is no on-chain revocation list and no pause
switch anywhere in the stack. Rotating the authority key therefore means
deploying a whole new stack (verifier + LaunchPermit + RevenueTakeover +
TaxDistributorDeployer + TokenFactory + Launchpad) pinned to the new key,
and pointing the signer, frontend, and indexers at it.

Two consequences to plan around, not discover during an incident:

1. **The old stack cannot be switched off.** If the old key is
   compromised, anyone holding it can keep launching tokens through the
   old contracts forever. Rotation only makes those launches
   *unofficial*: they will not appear in the issuance log, the frontend,
   or the official token registry. Public communication must say exactly
   that, with the old contract addresses named, so users do not treat a
   forged-permit token as an official launch.
2. **Already-launched tokens are unaffected.** Each token's TaxToken,
   BondingCurve, TaxDistributor, and pair are standalone; the old
   RevenueTakeover singleton stays bound to the old factory and keeps
   governing creator-revenue votes for old tokens. The new stack's
   takeover governs only tokens launched through the new factory.
   Indexers must track both stacks, labelled by factory address.

Outstanding unexpired permits die on rotation: the permit digest binds
the LaunchPermit contract address, so an old permit cannot be consumed
by the new contract. With the proposed 24h TTL this is at most a day of
re-issuance, which is why short TTL is the de facto revocation mechanism.

## Detection: how a compromise would first be seen

- A `PermitConsumed` / `Launched` event on the official LaunchPermit /
  Launchpad with **no matching entry** in the hash-chained issuance log
  (match on launcher + nonce + params hash). This is the primary alarm;
  it requires the consumed-nonce reader and log publication from item 2
  to be live before mainnet.
- Issuance-log verification failure (`verifyIssuanceLog`) or a gap in
  `seq`: someone rewrote history; treat as compromise until proven
  otherwise.
- Signer host intrusion signals, or a permit signature circulating that
  the log does not contain.

Any one of these triggers the compromise path below. Do not wait for
certainty: a false rotation costs a redeploy and a day of re-issuance;
a late rotation costs official-looking forged launches.

## Compromise path (in order)

1. **Freeze issuance.** Stop the signer from issuing new permits
   immediately. Do not delete anything: snapshot the issuance log,
   signer config, and host logs for forensics before touching the host.
2. **Announce the freeze** on the official channels: issuance paused,
   old LaunchPermit/Launchpad/factory addresses named, any launch not
   in the public issuance log is not official. Keep it factual; do not
   speculate about the attacker.
3. **Generate the new seed** under the custody option CC chose
   (`docs/PERMIT_ISSUANCE.md`), on a machine that is not the suspect
   signer host. Derive the expanded public key and its keccak256;
   record only the hash in the deployment config. The seed never enters
   chat, tickets, or this repo.
4. **Dry-run the redeploy** locally (anvil, full-stack mode) with the
   new `AUTHORITY_PK_HASH` and the production economics env
   (`PLATFORM_ADDRESS`, `PANCAKE_FACTORY`, `WBNB`, `LP_RECIPIENT`,
   `VIRTUAL_BNB_RESERVE_WEI`, `GRADUATION_THRESHOLD_WEI`,
   `TOKENS_FOR_SALE_BPS`, `CREATOR_SHARE_BPS=7000`). Economics carry
   over unchanged unless CC decides otherwise during the incident.
5. **Deploy the new stack** with `DEPLOY_FULL_STACK=1` (plus
   `ALLOW_MAINNET=1` on chainId 56, CC approval only). The script
   validates all config before broadcasting and self-checks every
   pointer after; if any check fails or a wiring step was sent to a
   wrong address, abandon that stack and redeploy — wiring cannot be
   undone or repaired in place.
6. **Verify on BscScan** (source verification for all seven contracts)
   and read back on chain against the approved values (pass 39 — the
   script only checks factory fields against the env it was given, so
   this readback is where env typos are caught): `authorityPkHash`
   equals the new hash; `permit.consumer` is the new Launchpad;
   `factory.launchpad` and `takeover.factory` point at the new
   contracts; `factory.platform` is CC's platform address,
   `factory.lpRecipient` is the burn/locker address,
   `factory.pancakeFactory` / `factory.wbnb` are the canonical
   PancakeSwap V2 factory and WBNB, `factory.takeover` and
   `factory.distributorDeployer` are the new contracts; economics are
   virtual reserve 5 BNB, graduation 16 BNB, tokens-for-sale 8500 bps,
   creator share 7000 bps. Do not repoint the signer (step 7) until
   every value matches.
7. **Repoint the signer** at the new LaunchPermit address. Nonces start
   fresh on the new contract; the issuance log namespaces entries by
   (chainId, permitAddress) inside the entry hash (landed 2026-12-27),
   so old-stack entries neither block the new stack's live-permit slot
   nor advance its nonce sequence, while the daily cap still counts
   across stacks. Path discipline (pass 38 — the service watches one
   stack per process and its reader state file is namespace-bound):
   keep the SAME `PQ_LOG_PATH` (a fresh log would reset the daily cap
   and split the public history), but use a NEW `PQ_STATE_PATH` and
   `PQ_START_BLOCK` set to the new stack's deployment block (reusing
   the old state file makes the service refuse to start, by design),
   and a new `PQ_SNAPSHOT_PATH` if snapshots are configured. Keep a
   second reader instance on the old stack (its own state file) so
   consumed keys and compromise alarms from BOTH stacks keep flowing
   (`consumedKey` is namespaced the same way); do not repoint the old
   instance and lose its checkpoint.
8. **Carry the duplicate-name screen across the rotation** (pass 51).
   The new stack's reader only indexes the new Launchpad, so without
   this step a name+symbol pair already launched on the old stack
   could be re-issued as a copycat. Before repointing (or from the
   old reader instance kept running in step 7), export every launched
   (name, symbol) pair from the old stack's launched index to a JSON
   file — an array of `{"name": ..., "symbol": ...}` objects — and
   configure it on the new stack as `PQ_RESERVED_NAMES_FILE`. The
   service shape-checks the file at startup and refuses to start on a
   malformed one; those pairs then screen as duplicates alongside the
   new stack's own index. Pending permits need no export: since
   pass 52 the shared issuance log's name reservations are
   cross-namespace and **permanent** — any pair ever permitted on a
   previous stack sharing the log can never be re-permitted on the
   new stack, holder included. (Expiry + grace was not enough: the
   production reader never reports old-stack consumption, so a
   permit live at rotation that launched afterwards on the old
   stack freed its pair for copycat re-issue.) Keep the file
   configured for the life of the new stack; on a further rotation,
   merge in that stack's launched pairs too.
9. **Re-issue** permits to launchers whose old permits were live and
   unconsumed, under the normal policy limits; old nonces are void.
   Their old (name, symbol) pair is burned by the permanent
   cross-namespace reservation above, so re-issue is under a new
   name/symbol — tell affected launchers before rotating when the
   rotation is planned.
10. **Switch the frontend and indexers** to the new factory/launchpad,
    keep the old stack indexed but labelled deprecated, and publish the
    new official addresses with the same announcement channels as step 2.
11. **Monitor the old stack** indefinitely for `Launched` events;
    each one is a forged or unofficial launch to flag publicly if it
    is marketed as official.
12. **Post-incident**: root-cause the compromise before the new signer
    host is trusted with the new seed's operational copy; if the cause
    is unknown, change the custody option, not just the key.

## Planned rotation (no compromise)

Same steps minus the freeze/forensics, with two differences: announce
the cutover window in advance, and let live permits expire naturally
(max 24h) instead of re-issuing, so no launcher is surprised. Planned
rotation is also the rehearsal for the compromise path — run it once
on Chapel testnet before mainnet, timed, so the real thing has a known
duration.

## Pre-mainnet checklist derived from this runbook

- [ ] Custody option chosen by CC; seed generation + split backup done
      offline.
- [ ] Issuance log persisted and published before signatures are
      released; `verifyIssuanceLog` runs on a schedule.
- [ ] Consumed-nonce reader live, alarming on log-unmatched
      `PermitConsumed` events.
- [x] Signer log namespaced by (chainId, permitAddress) (2026-12-27).
- [ ] Chapel rehearsal of full-stack redeploy + repoint + re-issue,
      timed.
- [ ] Announcement templates (freeze / new addresses / old-stack
      warning) drafted in advance.
