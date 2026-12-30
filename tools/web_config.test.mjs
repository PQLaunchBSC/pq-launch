// web/config.mjs must mirror deployments/chapel.json exactly; a stale
// address in the page would send users to a dead/wrong contract.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { CONFIG } from '../web/config.mjs';
import { hasValidAddressChecksum } from './permit_request.mjs';

const chapel = JSON.parse(
  readFileSync(new URL('../deployments/chapel.json', import.meta.url), 'utf8'),
);
const lc = (s) => s.toLowerCase();

test('web config matches the Chapel deployment record', () => {
  assert.equal(CONFIG.chainId, chapel.chainId);
  assert.equal(lc(CONFIG.launchpad), lc(chapel.launchpad));
  assert.equal(lc(CONFIG.launchPermit), lc(chapel.launchPermit));
  assert.equal(lc(CONFIG.revenueTakeover), lc(chapel.revenueTakeover));
  assert.equal(lc(CONFIG.authorityPkHash), lc(chapel.authorityPkHash));
  assert.equal(lc(CONFIG.demoToken), lc(chapel.e2eTestLaunch.token));
  assert.equal(lc(CONFIG.demoCurve), lc(chapel.e2eTestLaunch.curve));
});

test('web config never silently points at mainnet or a guessed API', () => {
  assert.notEqual(CONFIG.chainId, 56);
  assert.ok(
    CONFIG.permitApiBase === '' || CONFIG.permitApiBase.startsWith('https://'),
    'permitApiBase must be empty (disabled) or https',
  );
});

// Pass 13: the hardcoded Chapel constants in the e2e launch script and
// the economics recorded in chapel.json were tied to nothing — a
// redeploy updating chapel.json + web config would leave the script
// silently signing for the old stack, and an economics typo in the
// record would go unnoticed.

test('chapel e2e script constants match the deployment record', () => {
  const script = readFileSync(new URL('./chapel_e2e_launch.mjs', import.meta.url), 'utf8');
  const grab = (re) => {
    const m = script.match(re);
    assert.ok(m, `pattern ${re} not found in chapel_e2e_launch.mjs`);
    return m[1];
  };
  assert.equal(Number(grab(/const CHAIN_ID = (\d+)n;/)), chapel.chainId);
  assert.equal(lc(grab(/const PERMIT_ADDRESS = '(0x[0-9a-fA-F]{40})';/)), lc(chapel.launchPermit));
  assert.equal(lc(grab(/const LAUNCHPAD = '(0x[0-9a-fA-F]{40})';/)), lc(chapel.launchpad));
});

test('chapel record economics match CC parameters and addresses are sane', () => {
  assert.equal(chapel.chainId, 97);
  assert.match(chapel.network, /testnet/i);
  assert.equal(chapel.economics.virtualBnbReserve, '5 BNB');
  assert.equal(chapel.economics.graduationThreshold, '16 BNB');
  assert.equal(chapel.economics.tokensForSaleBps, 8500);
  assert.equal(chapel.economics.creatorShareBps, 7000);
  assert.equal(lc(chapel.economics.lpRecipient), '0x000000000000000000000000000000000000dead');
  const addresses = [
    chapel.deployer, chapel.f1600Helper, chapel.verifier, chapel.launchPermit,
    chapel.revenueTakeover, chapel.taxDistributorDeployer, chapel.tokenFactory,
    chapel.launchpad,
  ];
  assert.equal(new Set(addresses.map(lc)).size, addresses.length, 'deployment addresses must be distinct');
  for (const a of addresses) {
    assert.match(a, /^0x[0-9a-fA-F]{40}$/);
    assert.notEqual(BigInt(a), 0n);
    assert.ok(hasValidAddressChecksum(a), `${a} must carry a valid EIP-55 checksum`);
  }
  assert.match(chapel.authorityPkHash, /^0x[0-9a-f]{64}$/);
});
