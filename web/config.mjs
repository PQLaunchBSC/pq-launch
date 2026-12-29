// Frontend deployment config (item 4). Values mirror
// deployments/chapel.json — tools/web_config.test.mjs fails if they
// drift, so update both together on redeploy. Mainnet config is a
// separate file later; nothing here may point at mainnet by accident.
export const CONFIG = Object.freeze({
  chainId: 97,
  chainName: 'BSC Chapel testnet',
  launchpad: '0x4E3562a9974Bff01b578014Be61887721cc082Dc',
  launchPermit: '0x431CD7ccd0CC31561024D4A76817E35380992769',
  revenueTakeover: '0x8F1132428d9E578D41326b81c387A92ab1b44081',
  // keccak256 of the expanded ML-DSA-65 authority public key, as pinned
  // in LaunchPermit. The page verifies every fetched pk blob against
  // this value (frontend_core.decodeAuthorityPkResponse); the blob
  // itself may be hosted anywhere untrusted.
  authorityPkHash:
    '0x487c336e0d565589a64585bb6f9d2edb7698ec52411e1268c1422bd39b8cc3bf',
  // Demo curve from the Chapel E2E launch (PQT test token).
  demoToken: '0xdebcfe2fb8936b6d55fa715dde5357c8cb93e3c3',
  demoCurve: '0x5cf6587ec80591765b096c52de2029fc675ba9d4',
  // Permit issuance API base URL (POST /permits, GET /authority-pk).
  // Empty until the service is hosted; the launch form stays disabled
  // rather than guessing an endpoint.
  permitApiBase: '',
});
