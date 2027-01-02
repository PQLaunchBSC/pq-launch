// Frontend deployment config (item 4). Values mirror
// deployments/chapel.json — tools/web_config.test.mjs fails if they
// drift, so update both together on redeploy. Mainnet config is a
// separate file later; nothing here may point at mainnet by accident.
export const CONFIG = Object.freeze({
  chainId: 97,
  chainName: 'BSC Chapel testnet',
  launchpad: '0x3bea8664f5cca61Db9a91Fb7ed1E5706e0D584e9',
  launchPermit: '0x37cb38a52e749250537923f8E9fB053a6b325Cf5',
  revenueTakeover: '0x4f61c3997dF9DCB40Bf8c6736EcF0Bb77f5e685E',
  // Registry + remaining system contracts, pinned so the takeover
  // beneficiary inspection (pass 39) can recognize other tokens'
  // system contracts and refuse to redirect creator tax into them.
  tokenFactory: '0x4fD352A6F8fa492f619eE7A040b391Fe52Cf16DC',
  verifier: '0x41D3E0c7C73C16B702142eDA8468D7569BfBD82B',
  // Pass 59: pinned like the other system contracts so the
  // creator-collision guard, token-list system set, and wiring
  // verification (verifier.f1600Helper() + platform != helper)
  // know the helper from config alone instead of an optional
  // on-chain probe that could degrade to "unknown".
  f1600Helper: '0xa419040654192808570ba6724778e1Af0d83890C',
  distributorDeployer: '0x300e04909B80A676C6b7380a479f8B4c83f14cBA',
  // Pass 56: pinned like the distributor deployer so the token
  // list's system-address set is complete from config alone.
  launchDeployer: '0x3fe11d5E8be6303E83E5C097098A54C7D5EaA5d7',
  // keccak256 of the expanded ML-DSA-65 authority public key, as pinned
  // in LaunchPermit. The page verifies every fetched pk blob against
  // this value (frontend_core.decodeAuthorityPkResponse); the blob
  // itself may be hosted anywhere untrusted.
  authorityPkHash:
    '0x487c336e0d565589a64585bb6f9d2edb7698ec52411e1268c1422bd39b8cc3bf',
  // Demo curve from the Chapel E2E launch (PQT test token).
  demoToken: '0x0854f68437fa017e896028f04fc1757b54d3ab4e',
  demoCurve: '0x436d1B30fBAaA8607a6a14ff8bc46Af0035A843a',
  // Permit issuance API base URL (POST /permits, GET /authority-pk).
  // Empty until the service is hosted; the launch form stays disabled
  // rather than guessing an endpoint.
  permitApiBase: '',
});
