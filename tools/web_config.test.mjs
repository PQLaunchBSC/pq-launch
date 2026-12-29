// web/config.mjs must mirror deployments/chapel.json exactly; a stale
// address in the page would send users to a dead/wrong contract.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { CONFIG } from '../web/config.mjs';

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
