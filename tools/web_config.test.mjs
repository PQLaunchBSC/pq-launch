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
  assert.equal(lc(CONFIG.tokenFactory), lc(chapel.tokenFactory));
  assert.equal(lc(CONFIG.verifier), lc(chapel.verifier));
  assert.equal(lc(CONFIG.f1600Helper), lc(chapel.f1600Helper));
  assert.equal(lc(CONFIG.distributorDeployer), lc(chapel.taxDistributorDeployer));
  assert.equal(lc(CONFIG.launchDeployer), lc(chapel.launchDeployer));
  assert.equal(lc(CONFIG.authorityPkHash), lc(chapel.authorityPkHash));
  assert.equal(lc(CONFIG.demoToken), lc(chapel.e2eTestLaunch.token));
  assert.equal(lc(CONFIG.demoCurve), lc(chapel.e2eTestLaunch.curve));
});

test('web config never silently points at mainnet or a guessed API', () => {
  assert.notEqual(CONFIG.chainId, 56);
  // Pass 22: app.mjs concatenates `${permitApiBase}/permits`, so a
  // trailing slash, path, query, or embedded credentials would break
  // requests or leak credentials into fetch URLs. Origin only.
  if (CONFIG.permitApiBase !== '') {
    const url = new URL(CONFIG.permitApiBase);
    assert.equal(url.protocol, 'https:');
    assert.equal(url.username, '');
    assert.equal(url.password, '');
    assert.equal(url.pathname, '/');
    assert.equal(url.search, '');
    assert.equal(url.hash, '');
    assert.ok(!CONFIG.permitApiBase.endsWith('/'), 'no trailing slash');
  }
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

// Pass 22: the page must carry a CSP with no inline script/style, so a
// future rendering bug cannot turn attacker-controlled token names
// into script execution. frame-ancestors is header-only; the hosting
// proxy must send it (documented in index.html).
test('index.html CSP forbids inline script and style', () => {
  const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
  const m = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/);
  assert.ok(m, 'CSP meta missing');
  const csp = m[1];
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /style-src 'self'/);
  assert.ok(!csp.includes('unsafe-inline'), 'no unsafe-inline');
  assert.ok(!csp.includes('unsafe-eval'), 'no unsafe-eval');
  assert.ok(!/<style[ >]/.test(html), 'no inline <style>');
  assert.ok(!/\son\w+\s*=/.test(html), 'no inline event handlers');
  const scripts = [...html.matchAll(/<script([^>]*)>/g)];
  assert.equal(scripts.length, 1);
  assert.match(scripts[0][1], /src="\.\/app\.mjs"/);
  assert.match(html, /<link rel="stylesheet" href="\.\/style\.css">/);
  assert.match(html, /<meta name="referrer" content="no-referrer">/);
});

// Pass 37: static-page residuals — explicit button types (a future
// form must not turn wallet actions into submits), decimal inputmode
// on numeric fields, and explicit object/worker/manifest denial so a
// later default-src loosening cannot silently reopen them.
test('index.html buttons/inputs/CSP residuals stay pinned', () => {
  const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
  const buttons = [...html.matchAll(/<button([^>]*)>/g)];
  assert.ok(buttons.length > 0);
  for (const b of buttons) assert.match(b[1], /type="button"/);
  const inputs = [...html.matchAll(/<input([^>]*)>/g)];
  assert.ok(inputs.length > 0);
  for (const i of inputs) assert.match(i[1], /autocomplete="off"/);
  for (const id of ['slippage', 'buyBnb', 'sellAmt', 'launchSupply',
                    'takeoverId', 'takeoverAmount']) {
    assert.match(html, new RegExp(`inputmode="decimal" id="${id}"`));
  }
  const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
  for (const d of ["object-src 'none'", "worker-src 'none'",
                   "manifest-src 'none'", "base-uri 'none'",
                   "form-action 'none'"]) {
    assert.ok(csp.includes(d), `CSP missing ${d}`);
  }
  // Every id app.mjs looks up must exist exactly once in the page.
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const lookedUp = new Set([...app.matchAll(/\$\('([A-Za-z]+)'\)/g)].map((m) => m[1]));
  assert.ok(lookedUp.size > 10);
  for (const id of lookedUp) {
    const occurrences = html.split(`id="${id}"`).length - 1;
    assert.equal(occurrences, 1, `id ${id} must appear exactly once`);
  }
});

// Pass 46: substring CSP assertions let an added source slip through
// (script-src 'self' https://evil.example still matched). Parse
// directives and pin the exact source list; likewise pin CONFIG's
// key set, chainName vs the record, demo addresses, duplicate
// button type attributes, and id lookups containing digits/-/_.
test('CSP directives, CONFIG keys, and page ids are exactly pinned', () => {
  const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
  const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
  const directives = Object.fromEntries(
    csp.split(';').map((d) => d.trim()).filter(Boolean)
      .map((d) => { const [name, ...src] = d.split(/\s+/); return [name, src]; }),
  );
  assert.deepEqual(directives, {
    'default-src': ["'none'"],
    'script-src': ["'self'"],
    'style-src': ["'self'"],
    'connect-src': ["'self'", 'https:'],
    'img-src': ["'self'"],
    'object-src': ["'none'"],
    'worker-src': ["'none'"],
    'manifest-src': ["'none'"],
    'base-uri': ["'none'"],
    'form-action': ["'none'"],
  });
  assert.deepEqual(Object.keys(CONFIG).sort(), [
    'authorityPkHash', 'chainId', 'chainName', 'demoCurve', 'demoToken',
    'distributorDeployer', 'f1600Helper', 'launchDeployer', 'launchPermit',
    'launchpad',
    'permitApiBase',
    'revenueTakeover', 'tokenFactory', 'verifier',
  ]);
  assert.equal(CONFIG.chainName, chapel.network);
  for (const a of [CONFIG.demoToken, CONFIG.demoCurve]) {
    assert.match(a, /^0x[0-9a-fA-F]{40}$/);
    assert.notEqual(BigInt(a), 0n);
    assert.ok(hasValidAddressChecksum(a), `${a} checksum`);
  }
  assert.notEqual(lc(CONFIG.demoToken), lc(CONFIG.demoCurve));
  for (const b of html.matchAll(/<button([^>]*)>/g)) {
    assert.equal((b[1].match(/\btype=/g) ?? []).length, 1, 'one type per button');
  }
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const lookedUp = new Set(
    [...app.matchAll(/\$\(['"]([A-Za-z0-9_-]+)['"]\)/g)].map((m) => m[1]),
  );
  assert.ok(lookedUp.size > 10);
  for (const id of lookedUp) {
    assert.equal(html.split(`id="${id}"`).length - 1, 1, `id ${id} once`);
  }
});
