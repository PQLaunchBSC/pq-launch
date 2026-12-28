// Tests for the reader polling daemon. Fake in-memory chain only;
// no network, no keys (fake signer for the matching log entry).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
        return { number: params[0], hash: this.hash(block) };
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
    sign: () => '0x' + 'ab'.repeat(64),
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
  const daemon = makeDaemon(chain, { nowMs: () => now, stalenessBoundMs: 60_000 });
  await daemon.pollOnce();
  assert.equal(daemon.getConsumed().size, 0);
  now += 61_000;
  assert.throws(() => daemon.getConsumed(), /stale_reader|not fresh/);
  assert.throws(() => daemon.getLaunched(), /not fresh/);
  await daemon.pollOnce();
  assert.equal(daemon.getConsumed().size, 0);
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
      return { ok: true, json: async () => ({ jsonrpc: '2.0', id, result: '0x10' }) };
    },
  });
  assert.equal(await ok('eth_blockNumber', []), '0x10');
  const err = createJsonRpcClient('http://localhost:8545', {
    fetchImpl: async (url, init) => {
      const { id } = JSON.parse(init.body);
      return {
        ok: true,
        json: async () => ({ jsonrpc: '2.0', id, error: { code: -32000, message: 'boom' } }),
      };
    },
  });
  await assert.rejects(() => err('eth_getLogs', []), /boom/);
  assert.throws(() => createJsonRpcClient('ftp://x'), /http/);
});
