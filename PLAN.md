# BSC Real Post-Quantum Meme Project Plan (approved by CC to start, 2026-12-27)
Roadmap: technical validation + public development first, then decide on token issuance.
1. Implement ML-DSA-44 verification locally (Solidity), measure gas
2. Push to GitHub (MarleyBuilds) and publish a public dev log
3. Deploy the verifier contract on the BSC testnet, open-source it on BscScan
4. Mainnet deployment + launch-permit signing mechanism
5. Decide how the token is issued
Differentiator: fully open source and independently verifiable (vs. QLaunch, which is closed source, and Qi, which only rides the name)
Decision (2026-12-27, CC): use ML-DSA-65 (NIST category 3); pure-contract verification with no dependency on the official precompile.
Decision (2026-12-27, CC): chose Route B — pure contract end to end, no dependency on the official precompile (even though Hooke has activated the ML-DSA-65 precompile on testnet).
Decision (2026-12-27, CC): token issuance modeled on Flap (tax-token template + internal bonding curve + graduation pool creation).
Order of attack (confirmed by CC, 2026-12-27): 1. Real token factory (Flap-style) → 2. Permit issuance mechanism → 3. Chapel testnet deployment + reproducible build → 4. Frontend + pre-mainnet security review.
Tax split decided (2026-12-27, CC): creator 70% / platform 30% of the 1%/1% tax, written as TokenFactory.DEFAULT_CREATOR_SHARE_BPS = 7000 for deployment config.
Community takeover of creator revenue (requested by CC 2026-12-27): token holders may vote to redirect the creator's 70% tax share to a community beneficiary (e.g. community treasury multisig); platform 30% untouched. Voting by locking tokens in the takeover contract (weight = locked amount, unlock after voting ends). Pass bar is deliberately high (CC: 10% of supply is too easy to capture): votes FOR must reach at least 35% of total supply (raised from 25% by CC) AND at least two thirds of votes cast; 3-day voting, 48h timelock before the redirect takes effect, proposal cooldown to prevent spam. Implement before item 2 (permit issuance).
Item 1.5 implemented 2026-12-27: RevenueTakeover singleton (35% of supply FOR + two thirds of votes cast, 3-day lock voting, 48h timelock, 7-day proposal cooldown, 14-day execution window); TaxDistributor creator beneficiary redirectable by takeover only; distributor creation split into TaxDistributorDeployer to keep TokenFactory within EIP-170.
Curve economics decided (2026-12-27, CC): virtual BNB reserve 5 BNB, graduation threshold 16 BNB, tokensForSale 85% (LP reserve 15%), LP tokens to burn address. Opening mcap ~5.9 BNB, graduation mcap ~104 BNB (~17.6x), pool open price ~2.8% above final curve price. Use same values on Chapel testnet; platform address on testnet = deployer wallet, mainnet platform address TBD by CC.
Permit issuance mode decided (2026-12-27, CC): open application with rate limits (anyone may apply; 24h permit validity, max 1 live permit per address, max 3 per day). Paid issuance may be added later. Key custody still TBD.
Authority key custody decided (2026-12-27, CC): offline seed generation + Shamir shard backup (2-of-3; CC holds one shard), signing service holds only a working copy designed as compromisable (rate limits, public issuance log, anomaly alarms). No real key generated yet; generation ceremony to be scheduled with CC before mainnet.
Tweet 2026-12-27 Chapel deployment: https://x.com/PQLaunch_Bsc/status/2137161358043210160
Tweet thread 2026-12-27 full progress (8 parts): https://x.com/PQLaunch_Bsc/status/2137177698753819057
Platform token decided (2026-12-27, CC): no early token; launch platform token only after mainnet launchpad is live, ideally as the first official launch through our own permit mechanism.
