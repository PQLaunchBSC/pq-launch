// Tests for the reader polling daemon. Fake in-memory chain only;
// no network, no keys (fake signer for the matching log entry).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { createJsonRpcClient, createReaderDaemon } from './reader_daemon.mjs';
import { PERMIT_CONSUMED_TOPIC0 } from './consumed_nonce_reader.mjs';
import { LAUNCHED_TOPIC0, NAME_SELECTOR, SYMBOL_SELECTOR } from './launched_token_index.mjs';
import { IssuanceLog, consumedKey, issuePermit } from './permit_signer.mjs';

const CHAIN_ID = 97;
const PERMIT = '0x1111111111111111111111111111111111111111';
const LAUNCHPAD = '0x2222222222222222222222222222222222222222';
const LAUNCHER = '0x3333333333333333333333333333333333333333';
const TOKEN = '0x4444444444444444444444444444444444444444';
const NOW = 1_800_000_000;

const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addrTopic = (a) => '0x' + '00'.repeat(12) + a.slice(2);
const hashOf = (n) => '0x' + word(n);

function abiString(s) {
  const bytes = new TextEncoder().encode(s);
  const padded = Buffer.alloc(Math.ceil(bytes.length / 32) * 32);
  Buffer.from(bytes).copy(padded);
  return '0x' + word(32) + word(bytes.length) + padded.toString('hex');
}

class FakeChain {
  constructor({ head = 130, chainId = CHAIN_ID } = {}) {
    this.head = head;
    this.chainId = chainId;
    this.logs = [];
    this.hashOverrides = new Map();
    this.metadata = new Map([[TOKEN, { name: 'Quantum Cat', symbol: 'QCAT' }]]);
    this.maxLogRange = Infinity;
    this.getLogsCalls = 0;
    // Finalized-block timestamp the daemon's age gate reads
    // (pass 20); tests with a fake clock set this to match.
    this.timestampSeconds = Math.floor(Date.now() / 1000);
    this.timestampOverride = undefined; // raw value, for malformed cases
  }
  hash(block) {
    return this.hashOverrides.get(block) ?? hashOf(block + 1000);
  }
  addConsumed({ block, launcher = LAUNCHER, paramsHash, nonce, expiry, tx }) {
    this.logs.push({
      address: PERMIT,
      topics: [PERMIT_CONSUMED_TOPIC0, addrTopic(launcher), paramsHash],
      data: '0x' + word(nonce) + word(expiry),
      blockNumber: '0x' + block.toString(16),
      blockHash: this.hash(block),
      transactionHash: tx,
      logIndex: '0x0',
      removed: false,
    });
  }
  addLaunched({ block, token = TOKEN, creator = LAUNCHER, paramsHash, nonce, tx }) {
    this.logs.push({
      address: LAUNCHPAD,
      topics: [LAUNCHED_TOPIC0, addrTopic(token), addrTopic(creator), paramsHash],
      data: '0x' + word(nonce),
      blockNumber: '0x' + block.toString(16),
      blockHash: this.hash(block),
      transactionHash: tx,
      logIndex: '0x1',
      removed: false,
    });
  }
  rpc = async (method, params) => {
    switch (method) {
      case 'eth_chainId':
        return '0x' + this.chainId.toString(16);
      case 'eth_blockNumber':
        return '0x' + this.head.toString(16);
      case 'eth_getBlockByNumber': {
        const block = Number(BigInt(params[0]));
        return {
          number: params[0],
          hash: this.hash(block),
          timestamp:
            this.timestampOverride ?? '0x' + this.timestampSeconds.toString(16),
        };
      }
      case 'eth_getLogs': {
        this.getLogsCalls += 1;
        const { address, topics, fromBlock, toBlock } = params[0];
        const from = Number(BigInt(fromBlock));
        const to = Number(BigInt(toBlock));
        if (to - from + 1 > this.maxLogRange) throw new Error('range too large');
        return this.logs.filter(
          (l) =>
            l.address === address &&
            l.topics[0] === topics[0] &&
            Number(BigInt(l.blockNumber)) >= from &&
            Number(BigInt(l.blockNumber)) <= to,
        );
      }
      case 'eth_call': {
        const meta = this.metadata.get(params[0].to);
        if (!meta) throw new Error('execution reverted');
        return abiString(params[0].data === NAME_SELECTOR ? meta.name : meta.symbol);
      }
      default:
        throw new Error(`unexpected method ${method}`);
    }
  };
}

function matchingLog() {
  const log = new IssuanceLog();
  const issued = issuePermit({
    request: {
      name: 'Quantum Cat',
      symbol: 'QCAT',
      totalSupply: 10n ** 27n,
      creator: LAUNCHER,
      launcher: LAUNCHER,
      metadataHash: '0x' + 'cd'.repeat(32),
    },
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    nowSeconds: NOW,
    sign: () => '0x' + 'ab'.repeat(3309),
    log,
  });
  return { log, issued };
}

function makeDaemon(chain, overrides = {}) {
  return createReaderDaemon({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    launchpadAddress: LAUNCHPAD,
    startBlock: 100,
    rpcs: [chain.rpc],
    confirmations: 15,
    ...overrides,
  });
}

test('poll scans finalized only, serves consumed/launched, persists checkpoint', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  const chain = new FakeChain({ head: 130 }); // finalized 115
  const { log, issued } = matchingLog();
  chain.addConsumed({
    block: 110,
    paramsHash: issued.permit.launchParamsHash,
    nonce: issued.permit.nonce,
    expiry: issued.permit.expiry,
    tx: hashOf(1),
  });
  chain.addLaunched({
    block: 110,
    paramsHash: issued.permit.launchParamsHash,
    nonce: issued.permit.nonce,
    tx: hashOf(1),
  });
  // Pending (not yet finalized) consumption must not be served.
  chain.addConsumed({
    block: 120,
    paramsHash: '0x' + 'ee'.repeat(32),
    nonce: 9,
    expiry: NOW + 3600,
    tx: hashOf(2),
  });
  const alerts = [];
  const daemon = makeDaemon(chain, {
    statePath,
    getLogEntries: () => log.entries,
    onAlert: (a) => alerts.push(a),
  });
  assert.throws(() => daemon.getConsumed(), /not fresh/);
  const status = await daemon.pollOnce();
  assert.equal(status.checkpointBlock, '115');
  assert.equal(status.consumedCount, 1);
  assert.equal(status.launchedCount, 1);
  assert.deepEqual(alerts, []);
  assert.ok(
    daemon.getConsumed().has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, issued.permit.nonce)),
  );
  const launched = daemon.getLaunched();
  // Pass 18: cached by state identity, not rebuilt per call.
  assert.equal(daemon.getLaunched(), launched);
  assert.equal(launched[0].name, 'Quantum Cat');
  assert.equal(launched[0].symbol, 'QCAT');
  assert.equal(launched[0].token, TOKEN);
  const saved = JSON.parse(readFileSync(statePath, 'utf8'));
  assert.equal(saved.checkpoints.at(-1).block, '115');

  // Restart: resumes from checkpoint, no rescan of old ranges, and
  // the newly finalized unmatched consumption alerts exactly once.
  chain.head = 140; // finalized 125
  const callsBefore = chain.getLogsCalls;
  const daemon2 = makeDaemon(chain, {
    statePath,
    getLogEntries: () => log.entries,
    onAlert: (a) => alerts.push(a),
  });
  await daemon2.pollOnce();
  assert.equal(daemon2.status().consumedCount, 2);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].type, 'unmatched_consumption');
  assert.equal(alerts[0].nonce, '9');
  await daemon2.pollOnce();
  assert.equal(alerts.length, 1, 'alert must not re-fire');
  assert.ok(chain.getLogsCalls - callsBefore <= 4, 'restart must not rescan from startBlock');
  rmSync(dir, { recursive: true, force: true });
});

test('freshness gate: stale scan pauses, next poll resumes', async () => {
  const chain = new FakeChain();
  let now = 1_000_000;
  chain.timestampSeconds = now / 1000;
  const daemon = makeDaemon(chain, { nowMs: () => now, stalenessBoundMs: 60_000 });
  await daemon.pollOnce();
  assert.equal(daemon.getConsumed().size, 0);
  now += 61_000;
  assert.throws(() => daemon.getConsumed(), /stale_reader|not fresh/);
  assert.throws(() => daemon.getLaunched(), /not fresh/);
  chain.timestampSeconds = Math.floor(now / 1000); // chain advanced too
  await daemon.pollOnce();
  assert.equal(daemon.getConsumed().size, 0);
});

test('pass 20: stuck finalized head pauses issuance despite successful polls', async () => {
  const chain = new FakeChain({ head: 130 }); // finalized 115, never advances
  let now = 1_800_000_000_000;
  chain.timestampSeconds = now / 1000 - 10;
  const daemon = makeDaemon(chain, { nowMs: () => now, stalenessBoundMs: 300_000 });
  await daemon.pollOnce();
  assert.equal(daemon.getConsumed().size, 0);
  assert.equal(daemon.status().finalizedBlock, '115');
  // Two hours pass; the provider keeps answering the same head, so
  // polls keep succeeding — but the finalized block is now stale
  // and the gate must close.
  now += 2 * 3600_000;
  const status = await daemon.pollOnce();
  assert.equal(status.fresh.ok, false);
  assert.match(status.fresh.reasons.join(' '), /finalized block is .* old/);
  assert.throws(() => daemon.getConsumed(), /not fresh/);
  assert.throws(() => daemon.getLaunched(), /not fresh/);
  // Chain resumes: a current finalized timestamp reopens the gate.
  chain.timestampSeconds = now / 1000 - 10;
  await daemon.pollOnce();
  assert.equal(daemon.getConsumed().size, 0);
});

test('pass 20: same finalized hash, different timestamps = disagreement', async () => {
  const a = new FakeChain();
  const b = new FakeChain();
  b.timestampSeconds = a.timestampSeconds + 3600; // same hash, invented time
  const alerts = [];
  const daemon = makeDaemon(a, { rpcs: [a.rpc, b.rpc], onAlert: (x) => alerts.push(x) });
  await assert.rejects(() => daemon.pollOnce(), /disagree/);
  assert.throws(() => daemon.getConsumed(), /not fresh/);
  assert.equal(alerts.filter((x) => x.type === 'provider_disagreement').length, 1);
  assert.equal(alerts[0].providerFinalizedTimestampsMs.length, 2);
});

test('pass 20: malformed finalized timestamp fails the poll closed', async () => {
  const chain = new FakeChain();
  chain.timestampOverride = 'not-a-quantity';
  const daemon = makeDaemon(chain);
  await assert.rejects(() => daemon.pollOnce(), /block\.timestamp/);
  assert.throws(() => daemon.getConsumed(), /not fresh/);
});

test('provider disagreement pauses immediately and alerts once', async () => {
  const a = new FakeChain();
  const b = new FakeChain();
  b.hashOverrides.set(115, hashOf(9999)); // finalized block differs
  const alerts = [];
  const daemon = makeDaemon(a, { rpcs: [a.rpc, b.rpc], onAlert: (x) => alerts.push(x) });
  await assert.rejects(() => daemon.pollOnce(), /disagree/);
  assert.throws(() => daemon.getConsumed(), /not fresh/);
  await assert.rejects(() => daemon.pollOnce(), /disagree/);
  assert.equal(alerts.filter((x) => x.type === 'provider_disagreement').length, 1);
});

test('checkpoint reorg walks back, drops orphaned events, rescans', async () => {
  const chain = new FakeChain({ head: 130 }); // finalized 115
  const daemon = makeDaemon(chain);
  await daemon.pollOnce();
  chain.addConsumed({
    block: 120,
    paramsHash: '0x' + 'aa'.repeat(32),
    nonce: 1,
    expiry: NOW + 3600,
    tx: hashOf(10),
  });
  chain.head = 140; // finalized 125
  await daemon.pollOnce();
  assert.ok(daemon.getConsumed().has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 1)));

  // Reorg 116..125: orphaned consumption gone, a different one lands.
  for (let block = 116; block <= 125; block++) chain.hashOverrides.set(block, hashOf(block + 5000));
  chain.logs = chain.logs.filter((l) => l.transactionHash !== hashOf(10));
  chain.addConsumed({
    block: 122,
    paramsHash: '0x' + 'bb'.repeat(32),
    nonce: 2,
    expiry: NOW + 3600,
    tx: hashOf(11),
  });
  await daemon.pollOnce();
  const consumed = daemon.getConsumed();
  assert.ok(!consumed.has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 1)));
  assert.ok(consumed.has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 2)));
  assert.equal(daemon.status().checkpointBlock, '125');
});

test('eth_getLogs range errors halve until the provider accepts', async () => {
  const chain = new FakeChain({ head: 130 });
  chain.maxLogRange = 4;
  chain.addConsumed({
    block: 114,
    paramsHash: '0x' + 'aa'.repeat(32),
    nonce: 3,
    expiry: NOW + 3600,
    tx: hashOf(20),
  });
  const daemon = makeDaemon(chain, { maxRange: 2000 });
  await daemon.pollOnce();
  assert.equal(daemon.status().checkpointBlock, '115');
  assert.ok(daemon.getConsumed().has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 3)));
});

test('wiring refuses missing startBlock/rpcs and corrupt or foreign state', async () => {
  const chain = new FakeChain();
  assert.throws(() => makeDaemon(chain, { startBlock: undefined }), /startBlock/);
  assert.throws(() => makeDaemon(chain, { rpcs: [] }), /rpcs/);
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  writeFileSync(statePath, 'not json');
  assert.throws(() => makeDaemon(chain, { statePath }), /not valid JSON/);
  const daemon = makeDaemon(chain, { statePath: join(dir, 'ok.json') });
  await daemon.pollOnce();
  const foreign = JSON.parse(readFileSync(join(dir, 'ok.json'), 'utf8'));
  foreign.chainId = 56;
  writeFileSync(statePath, JSON.stringify(foreign));
  assert.throws(() => makeDaemon(chain, { statePath }), /different deployment/);
  rmSync(dir, { recursive: true, force: true });
});

test('chain-id mismatch pauses issuance', async () => {
  const chain = new FakeChain({ chainId: 56 });
  const daemon = makeDaemon(chain);
  await assert.rejects(() => daemon.pollOnce(), /chain 56/);
  assert.throws(() => daemon.getConsumed(), /not fresh/);
});

test('JSON-RPC client validates the envelope', async () => {
  const ok = createJsonRpcClient('http://localhost:8545', {
    fetchImpl: async (url, init) => {
      const { id, method } = JSON.parse(init.body);
      assert.equal(method, 'eth_blockNumber');
      assert.equal(init.redirect, 'error');
      return new Response(JSON.stringify({ jsonrpc: '2.0', id, result: '0x10' }));
    },
  });
  assert.equal(await ok('eth_blockNumber', []), '0x10');
  const err = createJsonRpcClient('http://localhost:8545', {
    fetchImpl: async (url, init) => {
      const { id } = JSON.parse(init.body);
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32000, message: 'boom' } }),
      );
    },
  });
  await assert.rejects(() => err('eth_getLogs', []), /boom/);
  assert.throws(() => createJsonRpcClient('ftp://x'), /http/);
});

test('alert delivery is at-least-once: handler failure retries, success dedupes', async () => {
  const chain = new FakeChain({ head: 130 }); // finalized 115
  const { log } = matchingLog();
  // Consumption with no matching issuance-log entry = compromise alarm.
  chain.addConsumed({
    block: 110,
    paramsHash: '0x' + 'ee'.repeat(32),
    nonce: 9,
    expiry: NOW + 3600,
    tx: hashOf(7),
  });
  let attempts = 0;
  const delivered = [];
  const daemon = makeDaemon(chain, {
    getLogEntries: () => log.entries,
    onAlert: async (a) => {
      attempts += 1;
      if (attempts === 1) throw new Error('webhook down'); // sync throw
      if (attempts === 2) return Promise.reject(new Error('webhook 500')); // async reject
      delivered.push(a);
    },
  });
  await daemon.pollOnce();
  assert.equal(attempts, 1);
  assert.equal(delivered.length, 0);
  assert.equal(daemon.status().pendingAlerts, 1);
  assert.match(daemon.status().lastAlertError, /webhook down/);
  await daemon.pollOnce();
  assert.equal(attempts, 2, 'undelivered alert must retry next poll');
  assert.equal(delivered.length, 0);
  await daemon.pollOnce();
  assert.equal(attempts, 3);
  assert.equal(delivered.length, 1);
  assert.equal(delivered[0].type, 'unmatched_consumption');
  assert.equal(daemon.status().pendingAlerts, 0);
  await daemon.pollOnce();
  assert.equal(attempts, 3, 'delivered alert must not re-fire');
});

test('pass 25: hung alert handler times out instead of wedging the poll loop', async () => {
  const chain = new FakeChain({ head: 130 }); // finalized 115
  const { log } = matchingLog();
  chain.addConsumed({
    block: 110,
    paramsHash: '0x' + 'ee'.repeat(32),
    nonce: 9,
    expiry: NOW + 3600,
    tx: hashOf(9),
  });
  let hang = true;
  const delivered = [];
  const daemon = makeDaemon(chain, {
    getLogEntries: () => log.entries,
    alertTimeoutMs: 50,
    onAlert: (a) => (hang ? new Promise(() => {}) : delivered.push(a)),
  });
  // Pre-fix this poll never settled (inFlight stuck forever).
  await daemon.pollOnce();
  assert.equal(delivered.length, 0);
  assert.equal(daemon.status().pendingAlerts, 1);
  assert.match(daemon.status().lastAlertError, /timed out/);
  hang = false;
  await daemon.pollOnce();
  assert.equal(delivered.length, 1, 'timed-out alert must retry and deliver');
  assert.equal(daemon.status().pendingAlerts, 0);
  assert.throws(() => makeDaemon(chain, { alertTimeoutMs: 0 }), /alertTimeoutMs/);
  assert.throws(() => createJsonRpcClient('https://rpc.example.com', { timeoutMs: 2 ** 31 }), /timeoutMs/);
});

test('alerts with no handler configured are not deduped away unseen', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  const chain = new FakeChain({ head: 130 });
  const { log } = matchingLog();
  chain.addConsumed({
    block: 110,
    paramsHash: '0x' + 'ee'.repeat(32),
    nonce: 9,
    expiry: NOW + 3600,
    tx: hashOf(8),
  });
  const silent = makeDaemon(chain, { statePath, getLogEntries: () => log.entries });
  await silent.pollOnce();
  assert.equal(silent.status().pendingAlerts, 1);

  // Restart with a handler wired: the historical alarm still fires,
  // exactly once.
  const alerts = [];
  const wired = makeDaemon(chain, {
    statePath,
    getLogEntries: () => log.entries,
    onAlert: (a) => alerts.push(a),
  });
  await wired.pollOnce();
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].type, 'unmatched_consumption');
  await wired.pollOnce();
  assert.equal(alerts.length, 1);
  rmSync(dir, { recursive: true, force: true });
});

test('pass 11: out-of-range and wrong-blockHash logs are rejected, gate stays closed', async () => {
  const chain = new FakeChain({ head: 130 }); // finalized 115, startBlock 100
  // A consumption planted before startBlock with a fabricated hash.
  chain.logs.push({
    address: PERMIT,
    topics: [PERMIT_CONSUMED_TOPIC0, addrTopic(LAUNCHER), '0x' + 'aa'.repeat(32)],
    data: '0x' + word(7) + word(NOW + 3600),
    blockNumber: '0x32', // block 50
    blockHash: '0x' + 'ff'.repeat(32),
    transactionHash: '0x' + 'ee'.repeat(32),
    logIndex: '0x0',
    removed: false,
  });
  // FakeChain filters by range, so serve the planted log raw.
  const rawRpc = async (method, params) => {
    if (method === 'eth_getLogs' && params[0].address === PERMIT) return chain.logs;
    return chain.rpc(method, params);
  };
  const daemon = makeDaemon(chain, { rpcs: [rawRpc] });
  await assert.rejects(() => daemon.pollOnce(), /outside requested range/);
  assert.throws(() => daemon.getConsumed(), /not fresh/);

  const chain2 = new FakeChain({ head: 130 });
  chain2.addConsumed({
    block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 8,
    expiry: NOW + 3600, tx: hashOf(30),
  });
  chain2.logs[0].blockHash = '0x' + 'ff'.repeat(32); // not the canonical hash
  const daemon2 = makeDaemon(chain2);
  await assert.rejects(() => daemon2.pollOnce(), /canonical/);
  assert.throws(() => daemon2.getConsumed(), /not fresh/);
});

test('pass 11: providers must agree on logs and metadata, not just the head hash', async () => {
  const a = new FakeChain({ head: 130 });
  const b = new FakeChain({ head: 130 });
  a.addLaunched({
    block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 1, tx: hashOf(40),
  });
  // b omits the launch: head hashes agree, log sets do not.
  const daemon = makeDaemon(a, { rpcs: [a.rpc, b.rpc] });
  await assert.rejects(() => daemon.pollOnce(), /disagree on eth_getLogs/);
  assert.throws(() => daemon.getLaunched(), /not fresh/);

  const c = new FakeChain({ head: 130 });
  const d = new FakeChain({ head: 130 });
  for (const chain of [c, d]) {
    chain.addLaunched({
      block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 1, tx: hashOf(41),
    });
  }
  d.metadata.set(TOKEN, { name: 'Quantum Cat', symbol: 'FAKE' });
  const daemon2 = makeDaemon(c, { rpcs: [c.rpc, d.rpc] });
  await assert.rejects(() => daemon2.pollOnce(), /disagree on token metadata/);
});

test('pass 11: state file field validation (tampered key, event above checkpoint, startBlock)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  const chain = new FakeChain({ head: 130 });
  chain.addConsumed({
    block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 9,
    expiry: NOW + 3600, tx: hashOf(50),
  });
  await makeDaemon(chain, { statePath }).pollOnce();
  const good = JSON.parse(readFileSync(statePath, 'utf8'));
  assert.equal(good.version, 2);
  assert.equal(good.startBlock, '100');

  const tamperedKey = structuredClone(good);
  tamperedKey.consumedEvents[0].consumedKey =
    consumedKey(CHAIN_ID, PERMIT, '0x9999999999999999999999999999999999999999', '9');
  writeFileSync(statePath, JSON.stringify(tamperedKey));
  assert.throws(() => makeDaemon(chain, { statePath }), /malformed consumed/);

  const aboveCheckpoint = structuredClone(good);
  aboveCheckpoint.checkpoints = [{ block: '105', hash: hashOf(1105) }];
  writeFileSync(statePath, JSON.stringify(aboveCheckpoint));
  assert.throws(() => makeDaemon(chain, { statePath }), /outside its checkpoints/);

  writeFileSync(statePath, JSON.stringify(good));
  assert.throws(
    () => makeDaemon(chain, { statePath, startBlock: 90 }),
    /different deployment/,
  );

  const v1 = structuredClone(good);
  v1.version = 1;
  delete v1.startBlock;
  writeFileSync(statePath, JSON.stringify(v1));
  assert.throws(() => makeDaemon(chain, { statePath }), /unexpected fields|unrecognized/);
  rmSync(dir, { recursive: true, force: true });
});

test('pass 11: oversized token metadata aborts the poll instead of bloating state', async () => {
  const chain = new FakeChain({ head: 130 });
  chain.addLaunched({
    block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 1, tx: hashOf(60),
  });
  chain.metadata.set(TOKEN, { name: 'A'.repeat(5000), symbol: 'QCAT' });
  const daemon = makeDaemon(chain);
  await assert.rejects(() => daemon.pollOnce(), /exceeds 1024 bytes/);
  assert.throws(() => daemon.getLaunched(), /not fresh/);
});

test('pass 15: malformed overlap log reaches the disagreement alarm, not decode', async () => {
  // Primary returns a malformed consumed log at block 114; the
  // launched filter halves (range cap 8), so the first sub-range
  // scans only through 107 and block 114 is halving overlap.
  // Pre-fix the overlap copy was decoded immediately and every poll
  // died with decode_error; now it is skipped until the scan
  // reaches it, where cross-provider agreement judges it.
  const primary = new FakeChain({ head: 130 });
  primary.addConsumed({
    block: 114, paramsHash: '0x' + 'aa'.repeat(32), nonce: 9,
    expiry: NOW + 3600, tx: hashOf(70),
  });
  primary.logs[0].data = '0x1234'; // malformed
  const secondary = new FakeChain({ head: 130 });
  const capLaunched = (chain) => async (method, params) => {
    if (method === 'eth_getLogs' && params[0].address === LAUNCHPAD) {
      const size = Number(BigInt(params[0].toBlock) - BigInt(params[0].fromBlock)) + 1;
      if (size > 8) throw new Error('range too large');
    }
    return chain.rpc(method, params);
  };
  const alerts = [];
  const daemon = makeDaemon(primary, {
    rpcs: [capLaunched(primary), capLaunched(secondary)],
    onAlert: (a) => alerts.push(a),
  });
  await assert.rejects(
    () => daemon.pollOnce(),
    (e) => e.code === 'provider_disagreement',
  );
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].type, 'provider_log_disagreement');
  assert.equal(daemon.status().pendingAlerts, 0);
});

test('pass 15: quantity spelling, chain recheck, hung provider timeout', async () => {
  // Providers differing only in quantity leading zeros agree.
  const a = new FakeChain({ head: 130 });
  a.addConsumed({
    block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 9,
    expiry: NOW + 3600, tx: hashOf(71),
  });
  const b = new FakeChain({ head: 130 });
  b.logs = a.logs;
  const padded = async (method, params) => {
    const out = await b.rpc(method, params);
    if (method !== 'eth_getLogs') return out;
    return out.map((l) => ({
      ...l,
      blockNumber: '0x0' + BigInt(l.blockNumber).toString(16),
      logIndex: '0x00',
    }));
  };
  const agree = makeDaemon(a, { rpcs: [a.rpc, padded] });
  await agree.pollOnce();
  assert.equal(agree.status().consumedCount, 1);

  // Chain identity is rechecked every poll, not just at startup.
  const chain = new FakeChain({ head: 130 });
  const daemon = makeDaemon(chain);
  await daemon.pollOnce();
  chain.chainId = 56; // endpoint repointed after startup
  await assert.rejects(() => daemon.pollOnce(), (e) => e.code === 'chain_mismatch');
  assert.equal(daemon.status().fresh.ok, false);

  // A hung provider times out and the daemon recovers next poll.
  let hang = true;
  const hangable = async (method, params) => {
    if (hang && method === 'eth_blockNumber') return new Promise(() => {});
    return chain.rpc(method, params);
  };
  chain.chainId = CHAIN_ID;
  const timed = makeDaemon(chain, { rpcs: [hangable], rpcTimeoutMs: 50 });
  await assert.rejects(() => timed.pollOnce(), (e) => e.code === 'rpc_timeout');
  hang = false;
  await timed.pollOnce();
  assert.equal(timed.status().fresh.ok, true);
});

test('pass 15: JSON-RPC client caps body and provider error text', async () => {
  const chunk = new Uint8Array(1024 * 1024).fill(0x61);
  const huge = createJsonRpcClient('http://localhost:8545', {
    fetchImpl: async () => new Response(new ReadableStream({
      pull(controller) { controller.enqueue(chunk); },
    })),
  });
  await assert.rejects(() => huge('eth_getLogs', []), /response too large/);
  const loud = createJsonRpcClient('http://localhost:8545', {
    fetchImpl: async (url, init) => {
      const { id } = JSON.parse(init.body);
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id, error: { code: -1, message: 'x'.repeat(100_000) },
      }));
    },
  });
  await assert.rejects(
    () => loud('eth_blockNumber', []),
    (e) => e.message.length < 600,
  );
});

test('pass 15: state file rejects duplicate launched creator+nonce', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  const chain = new FakeChain({ head: 130 });
  chain.addLaunched({
    block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 1, tx: hashOf(72),
  });
  await makeDaemon(chain, { statePath }).pollOnce();
  const state = JSON.parse(readFileSync(statePath, 'utf8'));
  const dupe = structuredClone(state.launchedEvents[0]);
  dupe.token = '0x' + '99'.repeat(20);
  dupe.launchParamsHash = '0x' + 'bb'.repeat(32);
  dupe.transactionHash = hashOf(73);
  state.launchedEvents.push(dupe);
  state.metadata[dupe.token] = { name: 'Copycat', symbol: 'COPY' };
  writeFileSync(statePath, JSON.stringify(state));
  assert.throws(() => makeDaemon(chain, { statePath }), /duplicate launched/);
  rmSync(dir, { recursive: true, force: true });
});

test('pass 17: wiring rejects zero/duplicate addresses, bad startBlock, timer overflow', () => {
  const chain = new FakeChain();
  assert.throws(() => makeDaemon(chain, { permitAddress: '0x' + '00'.repeat(20) }), /non-zero/);
  assert.throws(() => makeDaemon(chain, { launchpadAddress: PERMIT }), /must differ/);
  assert.throws(() => makeDaemon(chain, { startBlock: true }), /startBlock/);
  assert.throws(() => makeDaemon(chain, { startBlock: 1.5 }), /startBlock/);
  assert.throws(() => makeDaemon(chain, { rpcTimeoutMs: 2 ** 40 }), /rpcTimeoutMs/);
  assert.throws(() => makeDaemon(chain, { onAlert: 'x' }), /onAlert/);
  const daemon = makeDaemon(chain);
  assert.throws(() => daemon.start(0), /intervalMs/);
});

test('pass 17: state loader enforces writer bounds; persist does not follow planted tmp symlink', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  const chain = new FakeChain({ head: 130 });
  await makeDaemon(chain, { statePath }).pollOnce();
  const state = JSON.parse(readFileSync(statePath, 'utf8'));

  const bloated = structuredClone(state);
  bloated.checkpoints = Array.from({ length: 129 }, (_, i) => ({
    block: String(100 + i), hash: hashOf(i),
  }));
  writeFileSync(statePath, JSON.stringify(bloated));
  assert.throws(() => makeDaemon(chain, { statePath }), /more checkpoints/);

  const hugeKey = structuredClone(state);
  hugeKey.alertedKeys = ['x'.repeat(2000)];
  writeFileSync(statePath, JSON.stringify(hugeKey));
  assert.throws(() => makeDaemon(chain, { statePath }), /alertedKeys/);

  // Planted symlink at the predictable tmp path must not be
  // followed: the victim file keeps its contents, state lands in
  // a fresh regular file.
  rmSync(statePath);
  const victim = join(dir, 'victim.txt');
  writeFileSync(victim, 'IMPORTANT');
  symlinkSync(victim, `${statePath}.tmp`);
  await makeDaemon(chain, { statePath }).pollOnce();
  assert.equal(readFileSync(victim, 'utf8'), 'IMPORTANT');
  assert.equal(JSON.parse(readFileSync(statePath, 'utf8')).format, 'pqlaunch-reader-state');
  rmSync(dir, { recursive: true, force: true });
});

test('pass 28: future startBlock never serves an empty index as fresh', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const chain = new FakeChain({ head: 130 }); // finalized 115
  const daemon = makeDaemon(chain, {
    statePath: join(dir, 'reader.json'), startBlock: 100_000,
  });
  await assert.rejects(() => daemon.pollOnce(), /before startBlock/);
  assert.equal(daemon.status().fresh.ok, false);
  assert.throws(() => daemon.getConsumed(), /not fresh/);
  assert.throws(() => daemon.getLaunched(), /not fresh/);
  // Once finality reaches startBlock the same daemon opens.
  chain.head = 100_020;
  const status = await daemon.pollOnce();
  assert.equal(status.checkpointBlock, '100005');
  assert.equal(daemon.getConsumed().size, 0);
  rmSync(dir, { recursive: true, force: true });
});

test('pass 28: state path shape refused at open, value caps in loader', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const chain = new FakeChain({ head: 130 });
  // Missing parent directory: refuse at construction, not ENOENT
  // on every poll after loading empty state.
  assert.throws(
    () => makeDaemon(chain, { statePath: join(dir, 'nope', 'reader.json') }),
    /does not exist/);
  // A directory as the state file is not "invalid JSON".
  assert.throws(() => makeDaemon(chain, { statePath: dir }), /not a regular file/);
  // startBlock beyond uint64 / unbounded decimal string.
  assert.throws(() => makeDaemon(chain, { startBlock: '9'.repeat(100) }), /startBlock/);
  assert.throws(() => makeDaemon(chain, { startBlock: 2n ** 64n }), /uint64/);

  // Persist a good state, then widen a nonce past uint256 (still
  // 78 digits): the loader must refuse what the writer cannot
  // produce. Same for a checkpoint block past uint64.
  const statePath = join(dir, 'reader.json');
  chain.addConsumed({
    block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 9,
    expiry: NOW + 3600, tx: hashOf(80),
  });
  await makeDaemon(chain, { statePath }).pollOnce();
  const good = JSON.parse(readFileSync(statePath, 'utf8'));
  const wideNonce = structuredClone(good);
  wideNonce.consumedEvents[0].nonce = '9'.repeat(78);
  wideNonce.consumedEvents[0].consumedKey =
    consumedKey(CHAIN_ID, PERMIT, LAUNCHER, '9'.repeat(78));
  writeFileSync(statePath, JSON.stringify(wideNonce));
  assert.throws(() => makeDaemon(chain, { statePath }), /malformed consumed/);
  const wideCheckpoint = structuredClone(good);
  wideCheckpoint.checkpoints = [{ block: '9'.repeat(20), hash: hashOf(1) }];
  writeFileSync(statePath, JSON.stringify(wideCheckpoint));
  assert.throws(() => makeDaemon(chain, { statePath }), /checkpoint is malformed/);
  rmSync(dir, { recursive: true, force: true });
});
