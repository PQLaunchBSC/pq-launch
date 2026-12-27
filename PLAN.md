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
