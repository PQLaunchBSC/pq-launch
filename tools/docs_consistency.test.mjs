// Pass 38: the design docs drifted behind reality (claiming nothing
// was deployed and decisions were still open after Chapel deployment
// and CC's 2026-12-27 calls), and the rotation runbook omitted the
// state-file/log-file path discipline the service enforces. A stale
// runbook is an incident-time hazard, so pin the load-bearing claims.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const readme = read('../README.md');
const notice = read('../NOTICE.md');
const design = read('../docs/LAUNCHPAD_DESIGN.md');
const issuance = read('../docs/PERMIT_ISSUANCE.md');
const reader = read('../docs/CONSUMED_NONCE_READER.md');
const runbook = read('../docs/ROTATION_RUNBOOK.md');

test('docs do not claim nothing is deployed while Chapel record exists', () => {
  const chapel = JSON.parse(read('../deployments/chapel.json'));
  assert.equal(chapel.chainId, 97);
  for (const [name, doc] of [
    ['README', readme], ['NOTICE', notice], ['LAUNCHPAD_DESIGN', design],
    ['PERMIT_ISSUANCE', issuance], ['CONSUMED_NONCE_READER', reader],
    ['ROTATION_RUNBOOK', runbook],
  ]) {
    assert.ok(!/nothing is\s+deployed to any network/i.test(doc), name);
    assert.ok(!/no token has been\s+issued/i.test(doc), name);
    assert.ok(!/no authority key exists yet/i.test(doc), name);
  }
  // The mainnet disclaimer must survive every status refresh.
  for (const [name, doc] of [['README', readme], ['NOTICE', notice]]) {
    assert.match(doc, /nothing has been deployed to mainnet/i, name);
  }
});

test('historical design draft is labelled superseded', () => {
  assert.match(design, /Superseded status/);
  assert.match(design, /deployments\/chapel\.json/);
});

test('issuance doc records the decided model, not an open question', () => {
  assert.match(issuance, /open to anyone, rate\s+limits only/);
  assert.ok(!/Issuance model, screening policy, custody option, and policy values\s+above all await CC/.test(issuance));
});

test('rotation runbook pins log/state path discipline', () => {
  // Same log (daily cap + public history), new state + start block
  // (namespace-bound state file), second reader for the old stack.
  assert.match(runbook, /SAME `PQ_LOG_PATH`/);
  assert.match(runbook, /NEW `PQ_STATE_PATH`/);
  assert.match(runbook, /PQ_START_BLOCK/);
  assert.match(runbook, /second reader instance on the old stack/);
  assert.match(reader, /second\s+instance with its own state file/);
});

test('precompile mainnet claim is date-bound, not timeless', () => {
  assert.match(readme, /was not active as of that 2026-12-27 check/);
  assert.ok(!/on mainnet 0x71 still/.test(readme));
});
