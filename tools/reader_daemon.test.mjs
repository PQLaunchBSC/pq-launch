// Tests for the reader polling daemon. Fake in-memory chain only;
// no network, no keys (fake signer for the matching log entry).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  AUTHORITY_PK_HASH_SELECTOR,
  CONSUMER_SELECTOR,
  PERMIT_CONTRACT_SELECTOR,
  createJsonRpcClient,
  createReaderDaemon,
} from './reader_daemon.mjs';
import { PERMIT_CONSUMED_TOPIC0 } from './consumed_nonce_reader.mjs';
import { LAUNCHED_TOPIC0, NAME_SELECTOR, SYMBOL_SELECTOR } from './launched_token_index.mjs';
import { IssuanceLog, consumedKey, issuePermit } from './permit_signer.mjs';
import { createPermitApi } from './permit_api.mjs';
import { TEST_ADDRESSES, withOwnershipProof } from './permit_proof_test_helper.mjs';

const CHAIN_ID = 97;
const PERMIT = '0x1111111111111111111111111111111111111111';
const LAUNCHPAD = '0x2222222222222222222222222222222222222222';
const LAUNCHER = '0x3333333333333333333333333333333333333333';
const TOKEN = '0x4444444444444444444444444444444444444444';
const AUTHORITY_PK_HASH = '0x' + 'ab'.repeat(32);
const NOW = 1_800_000_000;

const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addrWord = (a) => '0x' + '00'.repeat(12) + a.slice(2);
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
    // On-chain wiring the daemon cross-checks every poll;
    // correctly wired by default, tests break one leg at a time.
    this.wiring = {
      permitContract: PERMIT,
      consumer: LAUNCHPAD,
      authorityPkHash: AUTHORITY_PK_HASH,
    };
    this.wiringRaw = new Map(); // `${to}:${data}` -> raw return, malformed cases
    this.wiringCalls = []; // { to, data, block } per wiring eth_call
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
        const { to, data } = params[0];
        const wiringAnswers = new Map([
          [`${LAUNCHPAD}:${PERMIT_CONTRACT_SELECTOR}`, () => addrWord(this.wiring.permitContract)],
          [`${PERMIT}:${CONSUMER_SELECTOR}`, () => addrWord(this.wiring.consumer)],
          [`${PERMIT}:${AUTHORITY_PK_HASH_SELECTOR}`, () => this.wiring.authorityPkHash],
        ]);
        const answer = wiringAnswers.get(`${to}:${data}`);
        if (answer) {
          this.wiringCalls.push({ to, data, block: params[1] });
          return this.wiringRaw.get(`${to}:${data}`) ?? answer();
        }
        const meta = this.metadata.get(to);
        if (!meta) throw new Error('execution reverted');
        return abiString(data === NAME_SELECTOR ? meta.name : meta.symbol);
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
    authorityPkHash: AUTHORITY_PK_HASH,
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
  writeFileSync(statePath, 'not json', { mode: 0o600 });
  assert.throws(() => makeDaemon(chain, { statePath }), /not valid JSON/);
  const daemon = makeDaemon(chain, { statePath: join(dir, 'ok.json') });
  await daemon.pollOnce();
  const foreign = JSON.parse(readFileSync(join(dir, 'ok.json'), 'utf8'));
  foreign.chainId = 56;
  writeFileSync(statePath, JSON.stringify(foreign), { mode: 0o600 });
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
  // Pass 59: a metadata disagreement no longer rejects the poll
  // or blocks the consumed set; it marks the launched index
  // incomplete, which gates getLaunched alone.
  const s2 = await daemon2.pollOnce();
  assert.equal(s2.launchedIncomplete, true);
  assert.equal(s2.missingMetadataCount, 1);
  assert.equal(s2.consumedFresh, true);
  assert.equal(s2.launchedFresh, false);
  assert.equal(daemon2.getConsumed().size, 0);
  assert.throws(() => daemon2.getLaunched(), /launched index incomplete/);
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
  writeFileSync(statePath, JSON.stringify(tamperedKey), { mode: 0o600 });
  assert.throws(() => makeDaemon(chain, { statePath }), /malformed consumed/);

  const aboveCheckpoint = structuredClone(good);
  aboveCheckpoint.checkpoints = [{ block: '105', hash: hashOf(1105) }];
  writeFileSync(statePath, JSON.stringify(aboveCheckpoint), { mode: 0o600 });
  assert.throws(() => makeDaemon(chain, { statePath }), /outside its checkpoints/);

  writeFileSync(statePath, JSON.stringify(good), { mode: 0o600 });
  assert.throws(
    () => makeDaemon(chain, { statePath, startBlock: 90 }),
    /different deployment/,
  );

  const v1 = structuredClone(good);
  v1.version = 1;
  delete v1.startBlock;
  writeFileSync(statePath, JSON.stringify(v1), { mode: 0o600 });
  assert.throws(() => makeDaemon(chain, { statePath }), /unexpected fields|unrecognized/);
  rmSync(dir, { recursive: true, force: true });
});

test('pass 11/59: oversized token metadata never enters state; index incomplete, consumed served', async () => {
  const chain = new FakeChain({ head: 130 });
  chain.addLaunched({
    block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 1, tx: hashOf(60),
  });
  chain.metadata.set(TOKEN, { name: 'A'.repeat(5000), symbol: 'QCAT' });
  const daemon = makeDaemon(chain);
  // The oversized name is refused by the decoder and never
  // persisted; since pass 59 the poll still commits and the
  // consumed set serves, with only the index gated.
  const s = await daemon.pollOnce();
  assert.equal(s.launchedIncomplete, true);
  assert.match(s.launchedIncompleteReason, /exceeds 1024 bytes/);
  assert.equal(daemon.getConsumed().size, 0);
  assert.throws(() => daemon.getLaunched(), /launched index incomplete/);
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

test('pass 15/59: duplicate launched creator+nonce loads incomplete, not refused', async () => {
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
  writeFileSync(statePath, JSON.stringify(state), { mode: 0o600 });
  // Pass 59: the poll commits such duplicates with the index
  // incomplete (here the clone also duplicates the log
  // position), so the loader must accept its own writer's state
  // as incomplete instead of bricking restart. The index stays
  // gated; the consumed set serves after a poll.
  const daemon = makeDaemon(chain, { statePath });
  assert.equal(daemon.status().launchedIncomplete, true);
  await daemon.pollOnce();
  assert.equal(daemon.status().launchedIncomplete, true);
  assert.equal(daemon.getConsumed().size, 0);
  assert.throws(() => daemon.getLaunched(), /launched index incomplete/);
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
  writeFileSync(statePath, JSON.stringify(bloated), { mode: 0o600 });
  assert.throws(() => makeDaemon(chain, { statePath }), /more checkpoints/);

  const hugeKey = structuredClone(state);
  hugeKey.alertedKeys = ['x'.repeat(2000)];
  writeFileSync(statePath, JSON.stringify(hugeKey), { mode: 0o600 });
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
  // A directory as the state file is not "invalid JSON". (A
  // subdirectory, not `dir` itself: dir's parent is the shared
  // tmpdir, which the pass-59 parent-writability check refuses
  // before the regular-file check can speak.)
  mkdirSync(join(dir, 'state-as-dir'));
  assert.throws(
    () => makeDaemon(chain, { statePath: join(dir, 'state-as-dir') }),
    /not a regular file/,
  );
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
  // Hand-built: consumedKey itself refuses >uint256 nonces (pass 33).
  wideNonce.consumedEvents[0].consumedKey =
    `${CHAIN_ID}:${PERMIT}:${LAUNCHER}:${'9'.repeat(78)}`;
  writeFileSync(statePath, JSON.stringify(wideNonce), { mode: 0o600 });
  assert.throws(() => makeDaemon(chain, { statePath }), /malformed consumed/);
  const wideCheckpoint = structuredClone(good);
  wideCheckpoint.checkpoints = [{ block: '9'.repeat(20), hash: hashOf(1) }];
  writeFileSync(statePath, JSON.stringify(wideCheckpoint), { mode: 0o600 });
  assert.throws(() => makeDaemon(chain, { statePath }), /checkpoint is malformed/);
  rmSync(dir, { recursive: true, force: true });
});

test('pass 29: getConsumed serves a cached read-only set', async () => {
  const chain = new FakeChain({ head: 130 }); // finalized 115
  chain.addConsumed({
    block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 5,
    expiry: NOW + 3600, tx: hashOf(90),
  });
  const daemon = makeDaemon(chain);
  await daemon.pollOnce();
  const consumed = daemon.getConsumed();
  assert.ok(consumed instanceof Set);
  assert.ok(consumed.has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 5)));
  // Same instance while state is unchanged (no per-call rebuild),
  // and mutation is refused: deleting a key would free a live
  // permit slot for every later caller sharing the instance.
  assert.equal(daemon.getConsumed(), consumed);
  assert.throws(() => consumed.add('x'), /read-only/);
  assert.throws(
    () => consumed.delete(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 5)), /read-only/);
  assert.throws(() => consumed.clear(), /read-only/);
  assert.equal(consumed.size, 1);
  // Pass 53: a poll that commits no event change keeps the same
  // snapshot instance (version-keyed cache; state identity used
  // to change every poll and force a rebuild per interval).
  await daemon.pollOnce();
  assert.equal(daemon.getConsumed(), consumed);
  // A poll that commits a new consumption replaces the snapshot.
  chain.addConsumed({
    block: 116, paramsHash: '0x' + 'bb'.repeat(32), nonce: 6,
    expiry: NOW + 3600, tx: hashOf(91),
  });
  chain.head = 131; // finalized 116
  await daemon.pollOnce();
  assert.notEqual(daemon.getConsumed(), consumed);
  assert.ok(daemon.getConsumed().has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 5)));
  assert.ok(daemon.getConsumed().has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 6)));
});

test('pass 30: mid-poll alerts dedupe per episode, block hashes cross-checked', async () => {
  // One continuing finalized-head disagreement alerts once, not
  // once per poll as the finalized block advances; failing
  // delivery keeps exactly one pending key.
  const a = new FakeChain({ head: 130 });
  const b = new FakeChain({ head: 130 });
  b.hashOverrides.set(115, hashOf(9999));
  b.hashOverrides.set(116, hashOf(9998));
  b.hashOverrides.set(117, hashOf(9997));
  const alerts = [];
  let deliver = true;
  const daemon = makeDaemon(a, {
    rpcs: [a.rpc, b.rpc],
    onAlert: (x) => {
      if (!deliver) throw new Error('webhook down');
      alerts.push(x);
    },
  });
  for (const head of [130, 131, 132]) {
    a.head = head;
    b.head = head;
    await assert.rejects(() => daemon.pollOnce(), /disagree/);
  }
  assert.equal(alerts.filter((x) => x.type === 'provider_disagreement').length, 1);
  assert.equal(daemon.status().pendingAlerts, 0);

  // Providers agree again: poll succeeds and re-arms the alarm, so
  // a later disagreement episode alerts again.
  b.hashOverrides.clear();
  await daemon.pollOnce();
  b.hashOverrides.set(118, hashOf(9996));
  a.head = 133;
  b.head = 133;
  await assert.rejects(() => daemon.pollOnce(), /disagree/);
  assert.equal(alerts.filter((x) => x.type === 'provider_disagreement').length, 2);

  // Failing delivery: pending stays at one distinct key.
  const c = new FakeChain({ head: 130 });
  const d = new FakeChain({ head: 130 });
  d.hashOverrides.set(115, hashOf(9999));
  d.hashOverrides.set(116, hashOf(9998));
  const failing = makeDaemon(c, {
    rpcs: [c.rpc, d.rpc],
    onAlert: () => { throw new Error('webhook down'); },
  });
  for (const head of [130, 131]) {
    c.head = head;
    d.head = head;
    await assert.rejects(() => failing.pollOnce(), /disagree/);
  }
  assert.equal(failing.status().pendingAlerts, 1);

  // Checkpoint hash is cross-checked: the primary returning the
  // stored hash must not suppress reorg detection when the other
  // provider reports a different canonical hash at the checkpoint.
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  const p1 = new FakeChain({ head: 130 });
  const s1 = new FakeChain({ head: 130 });
  const seedDaemon = makeDaemon(p1, { rpcs: [p1.rpc, s1.rpc], statePath });
  await seedDaemon.pollOnce(); // checkpoint 115
  p1.head = 140;
  s1.head = 140;
  await seedDaemon.pollOnce(); // checkpoint 125
  const p2 = new FakeChain({ head: 141 }); // lies: old hash at 125
  const s2 = new FakeChain({ head: 141 });
  s2.hashOverrides.set(125, hashOf(424242)); // honest: reorged
  const blockAlerts = [];
  const daemon2 = makeDaemon(p2, {
    rpcs: [p2.rpc, s2.rpc],
    statePath,
    onAlert: (x) => blockAlerts.push(x),
  });
  await assert.rejects(() => daemon2.pollOnce(), /disagree on the block hash at 125/);
  assert.throws(() => daemon2.getConsumed(), /not fresh/);
  assert.equal(blockAlerts.filter((x) => x.type === 'provider_block_disagreement').length, 1);
  // Primary honest too: the reorg walk-back proceeds and succeeds.
  p2.hashOverrides.set(125, hashOf(424242));
  await daemon2.pollOnce();
  assert.equal(daemon2.status().checkpointBlock, '126');
  rmSync(dir, { recursive: true, force: true });
});

test('pass 30: unknown wiring options refuse, quantity errors do not echo provider text', async () => {
  const chain = new FakeChain();
  assert.throws(() => makeDaemon(chain, { getLogEntry: () => [] }), /unknown createReaderDaemon option/);
  assert.throws(() => makeDaemon(chain, { statepath: '/tmp/x' }), /unknown createReaderDaemon option/);
  assert.throws(() => makeDaemon(chain, { alertTimeoutMS: 1 }), /unknown createReaderDaemon option/);
  assert.throws(() => makeDaemon(chain, { nowMs: 123 }), /nowMs must be a function/);
  assert.throws(
    () => createJsonRpcClient('https://a.example.com', { timeoutMS: 1 }),
    /unknown createJsonRpcClient option/,
  );
  const huge = '0x' + 'f'.repeat(100_000);
  const daemon = makeDaemon(chain, {
    rpcs: [async (method) => (method === 'eth_chainId' ? huge : '0x0')],
  });
  await assert.rejects(
    () => daemon.pollOnce(),
    (err) => err.message.length < 200 && /string of length 100002/.test(err.message),
  );
});

test('pass 30: range size recovers after transient errors; reconcile is cached/incremental', async () => {
  // Transient eth_getLogs failure halves the range for that poll,
  // but the size grows back instead of staying halved forever.
  const chain = new FakeChain({ head: 215 }); // finalized 200
  const sizes = [];
  let failFirst = true;
  const rpc = async (method, params) => {
    if (method === 'eth_getLogs') {
      const from = Number(BigInt(params[0].fromBlock));
      const to = Number(BigInt(params[0].toBlock));
      sizes.push(to - from + 1);
      if (failFirst) {
        failFirst = false;
        throw new Error('transient provider error');
      }
    }
    return chain.rpc(method, params);
  };
  const daemon = makeDaemon(chain, { rpcs: [rpc], maxRange: 64 });
  await daemon.pollOnce();
  assert.equal(Math.max(...sizes), 64);
  sizes.length = 0;
  chain.head = 300; // finalized 285: ranges of 32, no halving
  await daemon.pollOnce();
  assert.equal(Math.max(...sizes), 32);
  sizes.length = 0;
  chain.head = 400; // finalized 385: recovered to 64
  await daemon.pollOnce();
  assert.equal(Math.max(...sizes), 64);

  // Reconciliation cache: unchanged events + log skip the full
  // chain re-verification even as the checkpoint advances; a log
  // append verifies only the new segment; a broken appended
  // segment still refuses.
  const { log, issued } = matchingLog();
  const chain2 = new FakeChain({ head: 130 });
  chain2.addConsumed({
    block: 110,
    paramsHash: issued.permit.launchParamsHash,
    nonce: issued.permit.nonce,
    expiry: issued.permit.expiry,
    tx: hashOf(1),
  });
  let entries = log.entries;
  const daemon2 = makeDaemon(chain2, {
    getLogEntries: () => entries,
    onAlert: () => {},
  });
  await daemon2.pollOnce();
  // Same length+tip, tampered middle: only reachable if the poll
  // re-verified the whole chain (it must not — tip identifies it).
  entries = [{ ...log.entries[0], launcher: '0x' + '99'.repeat(20) }];
  chain2.head = 140; // checkpoint advances, events/log unchanged
  await daemon2.pollOnce();
  // Append a second, validly chained entry: segment verification
  // accepts it without re-hashing the (tampered-looking) prefix.
  const other = '0x' + '55'.repeat(20);
  issuePermit({
    request: {
      name: 'Other Cat', symbol: 'OCAT', totalSupply: 10n ** 21n,
      creator: other, launcher: other,
      metadataHash: '0x' + 'ef'.repeat(32),
    },
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    nowSeconds: NOW,
    sign: () => '0x' + 'ab'.repeat(3309),
    log,
  });
  entries = [entries[0], log.entries[1]];
  chain2.head = 150;
  await daemon2.pollOnce();
  // A broken appended segment (bad entry hash) still fails closed.
  entries = [...entries, { ...log.entries[1], seq: 3, entryHash: '0x' + 'ff'.repeat(32) }];
  chain2.head = 160;
  await assert.rejects(() => daemon2.pollOnce(), /issuance log failed verification/);
});

test('pass 31: catch-up commits in chunks, gate closed until complete, restart resumes', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  const chain = new FakeChain({ head: 215 }); // finalized 200, startBlock 100
  chain.addConsumed({
    block: 110,
    paramsHash: '0x' + 'ee'.repeat(32),
    nonce: 9,
    expiry: NOW + 3600,
    tx: hashOf(2),
  });
  const alerts = [];
  const ranges = [];
  const rpc = async (method, params) => {
    if (method === 'eth_getLogs') ranges.push(Number(BigInt(params[0].fromBlock)));
    return chain.rpc(method, params);
  };
  const overrides = {
    statePath,
    rpcs: [rpc],
    maxRange: 10,
    catchUpChunkBlocks: 25,
    getLogEntries: () => [],
    onAlert: (a) => alerts.push(a),
  };
  assert.throws(() => makeDaemon(chain, { catchUpChunkBlocks: 0 }), /catchUpChunkBlocks/);
  assert.throws(() => makeDaemon(chain, { catchUpChunkBlock: 25 }), /unknown createReaderDaemon option/);

  const daemon = makeDaemon(chain, overrides);
  const s1 = await daemon.pollOnce();
  assert.equal(s1.catchingUp, true);
  assert.equal(s1.catchUpTargetBlock, '200');
  assert.equal(s1.checkpointBlock, '129'); // 3 ranges of 10 from 100
  assert.equal(s1.consumedCount, 1);
  assert.equal(s1.fresh.ok, false);
  // Partial set is never served. The unmatched alarm fires on the
  // chunk that scanned the event (pass 32 early reconciliation),
  // not only on the completing poll.
  assert.throws(() => daemon.getConsumed(), /not fresh/);
  assert.throws(() => daemon.getLaunched(), /not fresh/);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].type, 'unmatched_consumption');
  assert.equal(JSON.parse(readFileSync(statePath, 'utf8')).checkpoints.at(-1).block, '129');

  // Restart mid-catch-up resumes from the committed checkpoint,
  // not from startBlock, and the gate stays closed.
  ranges.length = 0;
  const daemon2 = makeDaemon(chain, overrides);
  assert.throws(() => daemon2.getConsumed(), /not fresh/);
  const s2 = await daemon2.pollOnce();
  assert.equal(s2.catchingUp, true);
  assert.equal(s2.checkpointBlock, '159');
  assert.ok(Math.min(...ranges) >= 130, 'restart must not rescan committed ranges');
  // The early alarm's dedupe key was persisted with chunk 1, so
  // the restarted daemon does not re-fire it.
  assert.equal(alerts.length, 1);

  const s3 = await daemon2.pollOnce();
  assert.equal(s3.checkpointBlock, '189');
  assert.equal(s3.catchingUp, true);
  const s4 = await daemon2.pollOnce();
  assert.equal(s4.checkpointBlock, '200');
  assert.equal(s4.catchingUp, false);
  assert.equal(s4.catchUpTargetBlock, null);
  assert.equal(s4.fresh.ok, true);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].type, 'unmatched_consumption');
  assert.ok(daemon2.getConsumed().has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, '9')));
  rmSync(dir, { recursive: true, force: true });
});

test('pass 31: falling behind after fresh closes the gate at once; start() re-polls immediately', async () => {
  const chain = new FakeChain({ head: 130 }); // finalized 115
  const daemon = makeDaemon(chain, { maxRange: 10, catchUpChunkBlocks: 25 });
  await daemon.pollOnce();
  assert.equal(daemon.status().fresh.ok, true);
  daemon.getConsumed(); // gate open

  chain.head = 215; // finalized jumps to 200, far past one chunk
  const s = await daemon.pollOnce();
  assert.equal(s.catchingUp, true);
  assert.equal(s.fresh.ok, false);
  // Closed immediately, not after the staleness bound ages out:
  // the partial set must not be served as complete.
  assert.throws(() => daemon.getConsumed(), /not fresh/);

  // start() with a long interval still finishes catch-up by
  // immediate re-poll, then stop() leaves nothing scheduled.
  daemon.start(60_000);
  try {
    const deadline = Date.now() + 5000;
    while (daemon.status().catchingUp && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 5));
    }
    assert.equal(daemon.status().catchingUp, false);
    assert.equal(daemon.status().checkpointBlock, '200');
    assert.equal(daemon.status().fresh.ok, true);
  } finally {
    daemon.stop();
  }
});

test('pass 31: reorg during catch-up walks back over chunk checkpoints', async () => {
  const chain = new FakeChain({ head: 215 }); // finalized 200
  chain.addConsumed({
    block: 110, paramsHash: '0x' + 'ee'.repeat(32), nonce: 9,
    expiry: NOW + 3600, tx: hashOf(2),
  });
  chain.addConsumed({
    block: 150, paramsHash: '0x' + 'dd'.repeat(32), nonce: 10,
    expiry: NOW + 3600, tx: hashOf(3),
  });
  const daemon = makeDaemon(chain, { maxRange: 10, catchUpChunkBlocks: 25 });
  await daemon.pollOnce(); // checkpoint 129
  const s2 = await daemon.pollOnce(); // checkpoint 159, both events
  assert.equal(s2.checkpointBlock, '159');
  assert.equal(s2.consumedCount, 2);

  // The 159 checkpoint is reorged away; 129 still matches. The
  // next poll walks back, drops the 150 event, rescans the chunk
  // and re-adds it exactly once, still catching up, gate closed.
  chain.hashOverrides.set(159, hashOf(9999));
  const s3 = await daemon.pollOnce();
  assert.equal(s3.catchingUp, true);
  assert.equal(s3.checkpointBlock, '159');
  assert.equal(s3.checkpointHash, hashOf(9999));
  assert.equal(s3.consumedCount, 2);
  assert.throws(() => daemon.getConsumed(), /not fresh/);
});

test('pass 32: early alarm survives stalled catch-up; undelivered retries per chunk', async () => {
  const chain = new FakeChain({ head: 215 }); // finalized 200, startBlock 100
  chain.addConsumed({
    block: 110, paramsHash: '0x' + 'ee'.repeat(32), nonce: 9,
    expiry: NOW + 3600, tx: hashOf(2),
  });
  let providerDown = false;
  const rpc = async (method, params) => {
    if (providerDown) throw new Error('provider down');
    return chain.rpc(method, params);
  };
  const alerts = [];
  const daemon = makeDaemon(chain, {
    rpcs: [rpc], maxRange: 10, catchUpChunkBlocks: 25,
    getLogEntries: () => [], onAlert: (a) => alerts.push(a),
  });
  const s1 = await daemon.pollOnce(); // chunk to 129, event committed
  assert.equal(s1.catchingUp, true);
  assert.equal(alerts.length, 1, 'unmatched event alarms on its chunk, not at completion');
  assert.equal(s1.pendingAlerts, 0);
  // Catch-up now stalls: the alarm is already out, exactly once.
  providerDown = true;
  await assert.rejects(() => daemon.pollOnce(), /provider down/);
  await assert.rejects(() => daemon.pollOnce(), /provider down/);
  assert.equal(alerts.length, 1);
  providerDown = false;
  await daemon.pollOnce();
  await daemon.pollOnce();
  const done = await daemon.pollOnce();
  assert.equal(done.catchingUp, false);
  assert.equal(alerts.length, 1, 'completing poll must not re-fire the early alarm');

  // Undelivered early alarm: pending is visible during catch-up
  // and delivery retries on the next chunk, still exactly once.
  const chain2 = new FakeChain({ head: 215 });
  chain2.addConsumed({
    block: 110, paramsHash: '0x' + 'ee'.repeat(32), nonce: 9,
    expiry: NOW + 3600, tx: hashOf(2),
  });
  let handlerDown = true;
  const alerts2 = [];
  const daemon2 = makeDaemon(chain2, {
    maxRange: 10, catchUpChunkBlocks: 25,
    getLogEntries: () => [],
    onAlert: (a) => {
      if (handlerDown) throw new Error('webhook down');
      alerts2.push(a);
    },
  });
  const t1 = await daemon2.pollOnce();
  assert.equal(t1.catchingUp, true);
  assert.equal(t1.pendingAlerts, 1, 'undelivered early alarm counts as pending');
  assert.deepEqual(alerts2, []);
  handlerDown = false;
  const t2 = await daemon2.pollOnce(); // next chunk retries delivery
  assert.equal(t2.catchingUp, true);
  assert.equal(t2.pendingAlerts, 0);
  assert.equal(alerts2.length, 1);
  await daemon2.pollOnce();
  const t4 = await daemon2.pollOnce();
  assert.equal(t4.catchingUp, false);
  assert.equal(alerts2.length, 1, 'no duplicate at completion');
});

test('pass 35: handler mutation cannot rewrite a pending alert; alert errors normalize in status', async () => {
  const chain = new FakeChain({ head: 130 });
  chain.addConsumed({
    block: 110, paramsHash: '0x' + 'ee'.repeat(32), nonce: 9,
    expiry: NOW + 3600, tx: hashOf(2),
  });
  const seen = [];
  let first = true;
  const daemon = makeDaemon(chain, {
    getLogEntries: () => [],
    onAlert: (a) => {
      seen.push({ ...a });
      if (first) {
        first = false;
        a.type = 'MUTATED';
        a.nonce = '999';
        throw 'webhook string failure';
      }
    },
  });
  const s1 = await daemon.pollOnce();
  assert.equal(s1.pendingAlerts, 1);
  assert.equal(s1.lastAlertError, 'webhook string failure');
  await daemon.pollOnce();
  assert.equal(seen.length, 2);
  assert.equal(seen[1].type, 'unmatched_consumption');
  assert.equal(seen[1].nonce, '9');
});

test('pass 35: state event on a checkpoint block must carry the checkpoint hash', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  try {
    const chain = new FakeChain({ head: 130 }); // finalized 115
    chain.addConsumed({
      block: 115, paramsHash: '0x' + 'ee'.repeat(32), nonce: 9,
      expiry: NOW + 3600, tx: hashOf(2),
    });
    await makeDaemon(chain, { statePath }).pollOnce();
    const saved = JSON.parse(readFileSync(statePath, 'utf8'));
    saved.consumedEvents[0].blockHash = hashOf(424242);
    writeFileSync(statePath, JSON.stringify(saved), { mode: 0o600 });
    assert.throws(
      () => makeDaemon(chain, { statePath }),
      /blockHash disagrees with its checkpoint/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('pass 35: unchanged poll skips the state rewrite; deleted file is recreated; status errors are capped', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  try {
    const chain = new FakeChain({ head: 130 });
    const daemon = makeDaemon(chain, { statePath });
    await daemon.pollOnce();
    const before = statSync(statePath);
    await daemon.pollOnce();
    const after = statSync(statePath);
    assert.equal(after.ino, before.ino, 'unchanged state must not be rewritten');
    assert.equal(after.mtimeMs, before.mtimeMs);
    rmSync(statePath);
    await daemon.pollOnce();
    assert.ok(statSync(statePath).isFile(), 'deleted state file is recreated');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  const daemon = makeDaemon(new FakeChain(), {
    rpcs: [async () => { throw 'x'.repeat(100_000); }],
  });
  await assert.rejects(() => daemon.pollOnce());
  const { lastError } = daemon.status();
  assert.ok(lastError.startsWith('error: xxx'));
  assert.ok(lastError.length <= 507, `lastError capped, got ${lastError.length}`);
});

test('pass 40: eth_getLogs count cap halves dense ranges, single block over cap fails', async () => {
  const chain = new FakeChain({ head: 130 }); // finalized 115, range 100-115
  let oversized = 0;
  const dense = async (method, params) => {
    if (method === 'eth_getLogs') {
      const from = Number(BigInt(params[0].fromBlock));
      const to = Number(BigInt(params[0].toBlock));
      if (to - from + 1 > 4) {
        oversized += 1;
        return Array.from({ length: 10_001 }, () => ({}));
      }
    }
    return chain.rpc(method, params);
  };
  const daemon = makeDaemon(chain, { rpcs: [dense] });
  await daemon.pollOnce();
  assert.ok(oversized > 0, 'oversized ranges were halved, not decoded');
  assert.equal(daemon.status().fresh.ok, true);
  assert.equal(daemon.status().checkpointBlock, '115');

  // One block returning over the cap cannot be halved away: it is
  // endpoint corruption (gas bound), and the gate stays closed.
  const single = makeDaemon(chain, {
    startBlock: 115,
    rpcs: [async (method, params) =>
      method === 'eth_getLogs'
        ? Array.from({ length: 10_001 }, () => ({}))
        : chain.rpc(method, params)],
  });
  await assert.rejects(() => single.pollOnce(), /single block/);
  assert.equal(single.status().fresh.ok, false);

  // The JSON-RPC client enforces the same count cap, so the
  // daemon's halving engages for real endpoints too.
  const client = createJsonRpcClient('http://localhost:8545', {
    fetchImpl: async (url, init) => {
      const { id } = JSON.parse(init.body);
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id, result: Array.from({ length: 10_001 }, () => ({})),
      }));
    },
  });
  await assert.rejects(() => client('eth_getLogs', []), /per range/);
});

test('pass 40: zero-valued event/checkpoint fields refuse to load from state', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  try {
    const chain = new FakeChain({ head: 130 });
    const { issued } = matchingLog();
    chain.addConsumed({
      block: 115,
      paramsHash: issued.permit.launchParamsHash,
      nonce: issued.permit.nonce,
      expiry: issued.permit.expiry,
      tx: hashOf(7),
    });
    chain.addLaunched({
      block: 115,
      paramsHash: issued.permit.launchParamsHash,
      nonce: issued.permit.nonce,
      tx: hashOf(7),
    });
    await makeDaemon(chain, { statePath }).pollOnce();
    const good = JSON.parse(readFileSync(statePath, 'utf8'));
    const zeroAddr = '0x' + '00'.repeat(20);
    const zeroHash = '0x' + '00'.repeat(32);
    const mutations = [
      (s) => { s.checkpoints[s.checkpoints.length - 1].hash = zeroHash; },
      (s) => { s.consumedEvents[0].launcher = zeroAddr; },
      (s) => { s.consumedEvents[0].launchParamsHash = zeroHash; },
      (s) => { s.consumedEvents[0].expiry = '0'; },
      (s) => { s.consumedEvents[0].transactionHash = zeroHash; },
      (s) => { s.launchedEvents[0].token = zeroAddr; },
      (s) => { s.launchedEvents[0].creator = zeroAddr; },
      (s) => { s.launchedEvents[0].blockHash = zeroHash; },
    ];
    for (const mutate of mutations) {
      const saved = structuredClone(good);
      mutate(saved);
      // Keep the consumedKey self-consistent where the launcher
      // changed, so only the zero check can refuse it.
      if (saved.consumedEvents[0].launcher === zeroAddr) {
        saved.consumedEvents[0].consumedKey =
          consumedKey(CHAIN_ID, PERMIT, zeroAddr, saved.consumedEvents[0].nonce);
      }
      writeFileSync(statePath, JSON.stringify(saved), { mode: 0o600 });
      assert.throws(() => makeDaemon(chain, { statePath }), /invalid_state|malformed|disagrees/);
    }
    writeFileSync(statePath, JSON.stringify(good), { mode: 0o600 });
    assert.ok(makeDaemon(chain, { statePath }));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('pass 48: provider error text cannot forge log lines', async () => {
  const forged = createJsonRpcClient('http://localhost:8545', {
    fetchImpl: async (url, init) => {
      const { id } = JSON.parse(init.body);
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id,
        error: { code: -1, message: 'down\n[pqlaunch] ALERT {"forged":true}\r\nnext' },
      }));
    },
  });
  await assert.rejects(
    () => forged('eth_blockNumber', []),
    (e) => !/[\n\r]/.test(e.message) && e.message.includes('ALERT'),
  );
  const thrown = createJsonRpcClient('http://localhost:8545', {
    fetchImpl: async () => { throw new Error('dial\n[pqlaunch] ALERT forged'); },
  });
  await assert.rejects(
    () => thrown('eth_blockNumber', []),
    (e) => !/[\n\r]/.test(e.message),
  );
});

test('pass 51: mid-poll finalized reorg aborts without persist; advance commits', async () => {
  // Wrap the fake rpc so the chain mutates after the first
  // eth_getLogs of the poll — i.e. after the finalized head was
  // fixed and scanning began, before the commit.
  const switchingRpc = (chain, mutate) => {
    let done = false;
    return async (method, params) => {
      const result = await chain.rpc(method, params);
      if (!done && method === 'eth_getLogs') {
        done = true;
        mutate();
      }
      return result;
    };
  };

  // Same finalized height, different hash (fork): abort, nothing
  // persisted, gate stays closed; the next poll rescans cleanly.
  {
    const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
    const statePath = join(dir, 'reader.json');
    const chain = new FakeChain({ head: 130 }); // finalized 115
    chain.addConsumed({
      block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 1,
      expiry: NOW + 3600, tx: hashOf(51),
    });
    const daemon = makeDaemon(chain, {
      statePath,
      rpcs: [switchingRpc(chain, () => chain.hashOverrides.set(115, hashOf(9999)))],
    });
    await assert.rejects(
      () => daemon.pollOnce(),
      (e) => e.code === 'finalized_reorg' && /changed hash during the poll/.test(e.message),
    );
    assert.equal(daemon.status().checkpointBlock, null);
    assert.throws(() => daemon.getConsumed(), /not fresh/);
    assert.throws(() => readFileSync(statePath, 'utf8'), /ENOENT/);
    chain.hashOverrides.delete(115);
    const status = await daemon.pollOnce();
    assert.equal(status.checkpointBlock, '115');
    assert.ok(daemon.getConsumed().has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 1)));
    rmSync(dir, { recursive: true, force: true });
  }

  // Finalized height retreats mid-poll: same abort, no persist.
  {
    const chain = new FakeChain({ head: 130 }); // finalized 115
    const daemon = makeDaemon(chain, {
      rpcs: [switchingRpc(chain, () => { chain.head = 120; })], // finalized 105
    });
    await assert.rejects(
      () => daemon.pollOnce(),
      (e) => e.code === 'finalized_reorg' && /retreated/.test(e.message),
    );
    assert.equal(daemon.status().checkpointBlock, null);
  }

  // Legitimate advance mid-poll (new blocks, same hash at the
  // poll's finalized height) must not be mistaken for a reorg:
  // this poll commits its own finalized checkpoint, the next
  // poll picks up the new head.
  {
    const chain = new FakeChain({ head: 130 }); // finalized 115
    const daemon = makeDaemon(chain, {
      rpcs: [switchingRpc(chain, () => { chain.head = 140; })], // finalized 125
    });
    const status = await daemon.pollOnce();
    assert.equal(status.checkpointBlock, '115');
    assert.equal(status.fresh.ok, true);
    assert.equal((await daemon.pollOnce()).checkpointBlock, '125');
  }

  // Partial catch-up chunk: the chunk checkpoint sits below the
  // poll's finalized head, and the re-check at that head covers
  // it (hash-chain ancestor). A mid-chunk fork at the finalized
  // height aborts the chunk commit too.
  {
    const chain = new FakeChain({ head: 215 }); // finalized 200
    const daemon = makeDaemon(chain, {
      maxRange: 10,
      catchUpChunkBlocks: 25,
      rpcs: [switchingRpc(chain, () => chain.hashOverrides.set(200, hashOf(9998)))],
    });
    await assert.rejects(
      () => daemon.pollOnce(),
      (e) => e.code === 'finalized_reorg',
    );
    assert.equal(daemon.status().checkpointBlock, null);
    chain.hashOverrides.delete(200);
    const status = await daemon.pollOnce();
    assert.equal(status.catchingUp, true); // chunk commits normally again
    assert.ok(status.checkpointBlock !== null);
  }
});

test('pass 52: undelivered mid-poll alert survives the condition clearing', async () => {
  const a = new FakeChain({ head: 130 });
  const b = new FakeChain({ head: 130 });
  b.hashOverrides.set(115, hashOf(9999)); // finalized disagreement
  const alerts = [];
  let handlerDown = true;
  const daemon = makeDaemon(a, {
    rpcs: [a.rpc, b.rpc],
    onAlert: (x) => {
      if (handlerDown) throw new Error('webhook down');
      alerts.push(x);
    },
  });
  await assert.rejects(() => daemon.pollOnce(), /disagree/);
  assert.equal(alerts.length, 0);
  assert.equal(daemon.status().pendingAlerts, 1);
  // Providers agree again AND the handler recovers: the retained
  // payload must still deliver (previously the complete poll
  // cleared the key and the alarm was lost forever).
  b.hashOverrides.clear();
  handlerDown = false;
  await daemon.pollOnce();
  assert.equal(alerts.filter((x) => x.type === 'provider_disagreement').length, 1);
  assert.equal(daemon.status().pendingAlerts, 0);
  // Delivered once: a later clean poll does not re-fire it.
  await daemon.pollOnce();
  assert.equal(alerts.filter((x) => x.type === 'provider_disagreement').length, 1);
});

test('pass 53: undelivered mid-poll alert survives a restart', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  const a = new FakeChain({ head: 130 });
  const b = new FakeChain({ head: 130 });
  b.hashOverrides.set(115, hashOf(9999)); // finalized disagreement
  const first = makeDaemon(a, {
    statePath,
    rpcs: [a.rpc, b.rpc],
    onAlert: () => { throw new Error('webhook down'); },
  });
  await assert.rejects(() => first.pollOnce(), /disagree/);
  assert.equal(first.status().pendingAlerts, 1);
  // The payload is durable in the state file, not just in memory.
  const persisted = JSON.parse(readFileSync(statePath, 'utf8'));
  assert.equal(persisted.pendingAlerts.length, 1);
  assert.equal(persisted.pendingAlerts[0].alert.type, 'provider_disagreement');
  // Restart with providers agreeing again and a healthy handler:
  // the retained alarm still delivers, exactly once.
  b.hashOverrides.clear();
  const alerts = [];
  const second = makeDaemon(a, {
    statePath,
    rpcs: [a.rpc, b.rpc],
    onAlert: (x) => alerts.push(x),
  });
  assert.equal(second.status().pendingAlerts, 1);
  await second.pollOnce();
  assert.equal(alerts.filter((x) => x.type === 'provider_disagreement').length, 1);
  assert.equal(second.status().pendingAlerts, 0);
  await second.pollOnce();
  assert.equal(alerts.filter((x) => x.type === 'provider_disagreement').length, 1);
  rmSync(dir, { recursive: true, force: true });
});

test('pass 53: legacy state without pendingAlerts loads; malformed pendingAlerts refuse', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  const chain = new FakeChain({ head: 130 });
  await makeDaemon(chain, { statePath }).pollOnce();
  const good = JSON.parse(readFileSync(statePath, 'utf8'));
  assert.deepEqual(good.pendingAlerts, []);
  // Pre-pass-53 file: no pendingAlerts field at all.
  const legacy = structuredClone(good);
  delete legacy.pendingAlerts;
  writeFileSync(statePath, JSON.stringify(legacy), { mode: 0o600 });
  await makeDaemon(chain, { statePath }).pollOnce();
  // Malformed variants refuse to open.
  const variants = [
    [{ key: 'provider_disagreement:episode', alert: { type: 'provider_disagreement', chainId: 1 } }],
    [{ key: 'reconciliation:x', alert: { type: 'reconciliation', chainId: CHAIN_ID } }],
    [{ key: 'provider_disagreement:episode', alert: { type: 'other', chainId: CHAIN_ID } }],
    [{ key: 'provider_disagreement:episode', alert: { type: 'provider_disagreement', chainId: CHAIN_ID, blob: 'x'.repeat(2000) } }],
    'not-an-array',
  ];
  for (const pendingAlerts of variants) {
    const bad = structuredClone(good);
    bad.pendingAlerts = pendingAlerts;
    writeFileSync(statePath, JSON.stringify(bad), { mode: 0o600 });
    assert.throws(() => makeDaemon(chain, { statePath }), /pendingAlerts|unrecognized shape/);
  }
  rmSync(dir, { recursive: true, force: true });
});

test('pass 53: provider chain mismatch fires an alert', async () => {
  const a = new FakeChain({ head: 130 });
  const wrong = new FakeChain({ head: 130, chainId: 56 });
  const alerts = [];
  const daemon = makeDaemon(a, {
    rpcs: [a.rpc, wrong.rpc],
    onAlert: (x) => alerts.push(x),
  });
  await assert.rejects(() => daemon.pollOnce(), /chain 56/);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].type, 'provider_chain_mismatch');
  assert.equal(alerts[0].seenChainId, '56');
  // Episode dedupe: a second poll on the same mismatch does not
  // re-alert while the condition persists.
  await assert.rejects(() => daemon.pollOnce(), /chain 56/);
  assert.equal(alerts.length, 1);
});

test('pass 53: metadata/index failure does not suppress the compromise alarm', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  const chain = new FakeChain({ head: 130 }); // finalized 115
  // Launched token with a name past the index cap (256 code
  // points) and past the old loader cap (512 units): index
  // build throws every poll. The launch has no
  // issuance-log entry, so unmatched_launch must still fire.
  chain.metadata.set(TOKEN, { name: 'X'.repeat(600), symbol: 'QCAT' });
  chain.addLaunched({
    block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 1, tx: hashOf(77),
  });
  const alerts = [];
  const daemon = makeDaemon(chain, {
    statePath,
    getLogEntries: () => [],
    onAlert: (x) => alerts.push(x),
  });
  // Pass 59: the poll commits with the index incomplete (the
  // 600-char name is fetched and persisted, the index build
  // rejects it); the alarm still fires exactly once.
  const s = await daemon.pollOnce();
  assert.equal(s.launchedIncomplete, true);
  assert.equal(s.missingMetadataCount, 0);
  assert.equal(daemon.getConsumed().size, 0);
  assert.throws(() => daemon.getLaunched(), /launched index incomplete/);
  assert.equal(alerts.filter((x) => x.type === 'unmatched_launch').length, 1);
  // Second poll: still incomplete, alarm deduped (dedupe key
  // committed with the scan).
  const s2 = await daemon.pollOnce();
  assert.equal(s2.launchedIncomplete, true);
  assert.equal(alerts.filter((x) => x.type === 'unmatched_launch').length, 1);
  // Restart loads the complete-metadata-but-unbuildable state as
  // incomplete instead of refusing to open (pass 59).
  const restarted = makeDaemon(chain, {
    statePath, getLogEntries: () => [], onAlert: (x) => alerts.push(x),
  });
  assert.equal(restarted.status().launchedIncomplete, true);
  await restarted.pollOnce();
  assert.equal(restarted.getConsumed().size, 0);
  assert.throws(() => restarted.getLaunched(), /launched index incomplete/);
  assert.equal(alerts.filter((x) => x.type === 'unmatched_launch').length, 1);
  rmSync(dir, { recursive: true, force: true });
});

test('pass 54/59: undelivered partial alert survives a completing poll with incomplete index', async () => {
  const chain = new FakeChain({ head: 130 }); // finalized 115
  let handlerDown = true;
  const delivered = [];
  const daemon = makeDaemon(chain, {
    maxRange: 5, catchUpChunkBlocks: 25,
    getLogEntries: () => [],
    onAlert: (a) => {
      if (handlerDown) throw new Error('webhook down');
      delivered.push(a);
    },
  });
  await daemon.pollOnce(); // complete, checkpoint 115

  // Partial chunk to 140 (exactly one chunk past the 115
  // ancestor, so the later walk-back rescan can complete in one
  // poll) commits an unmatched consumption whose alarm cannot
  // be delivered yet.
  chain.addConsumed({
    block: 130, paramsHash: '0x' + 'ee'.repeat(32), nonce: 9,
    expiry: NOW + 3600, tx: hashOf(54),
  });
  chain.head = 156; // finalized 141
  const partial = await daemon.pollOnce();
  assert.equal(partial.catchingUp, true);
  assert.equal(partial.checkpointBlock, '140');
  assert.equal(partial.pendingAlerts, 1);
  assert.deepEqual(delivered, []);

  // Reorg removes the consumption before completion, so no later
  // reconciliation re-derives its alarm. The completing poll
  // walks back to 115, rescans, merges the pending partial alert
  // (delivery still failing), then hits metadata failure for a
  // launched token with no name()/symbol() — after reconciliation.
  // Since pass 59 that poll commits with the index incomplete
  // instead of throwing; the merged pending alarm must survive
  // in the committed reconcile cache either way.
  chain.logs = chain.logs.filter((l) => l.transactionHash !== hashOf(54));
  chain.hashOverrides.set(140, hashOf(9999));
  chain.head = 155; // finalized 140: the rescan completes
  const forkToken = '0x5555555555555555555555555555555555555555';
  chain.addLaunched({
    block: 120, token: forkToken, paramsHash: '0x' + 'aa'.repeat(32),
    nonce: 1, tx: hashOf(55),
  });
  const incomplete = await daemon.pollOnce();
  assert.equal(incomplete.launchedIncomplete, true);
  assert.equal(incomplete.catchingUp, false);
  assert.equal(daemon.getConsumed().size, 0);
  assert.throws(() => daemon.getLaunched(), /launched index incomplete/);
  assert.deepEqual(delivered, []);

  // Recovery poll must still deliver the partial alarm exactly
  // once (it was retained, not cleared by the failed completion).
  chain.metadata.set(forkToken, { name: 'Fork Cat', symbol: 'FCAT' });
  handlerDown = false;
  const done = await daemon.pollOnce();
  assert.equal(done.catchingUp, false);
  assert.equal(
    delivered.filter((a) => a.type === 'unmatched_consumption').length, 1,
    'partial-chunk alarm must not be lost by the incomplete completing poll',
  );
  assert.equal(delivered.filter((a) => a.type === 'unmatched_launch').length, 1);
  await daemon.pollOnce();
  assert.equal(
    delivered.filter((a) => a.type === 'unmatched_consumption').length, 1,
    'delivered partial alarm must not re-fire',
  );
});

test('pass 54: duplicate consumedKey events committed by a poll reload on restart', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  try {
    const chain = new FakeChain({ head: 130 }); // finalized 115
    // Same (launcher, nonce) consumed twice, different txs: the
    // poll commits both (reconciliation alarms duplicate), so the
    // loader must accept the state the writer produced.
    chain.addConsumed({
      block: 110, paramsHash: '0x' + 'ee'.repeat(32), nonce: 9,
      expiry: NOW + 3600, tx: hashOf(60),
    });
    chain.addConsumed({
      block: 111, paramsHash: '0x' + 'ee'.repeat(32), nonce: 9,
      expiry: NOW + 3600, tx: hashOf(61),
    });
    const alerts = [];
    const daemon = makeDaemon(chain, {
      statePath, getLogEntries: () => [], onAlert: (a) => alerts.push(a),
    });
    const s = await daemon.pollOnce();
    assert.equal(s.consumedCount, 2);
    assert.equal(alerts.filter((a) => a.type === 'duplicate_consumption').length, 1);

    const restarted = makeDaemon(chain, {
      statePath, getLogEntries: () => [], onAlert: (a) => alerts.push(a),
    });
    const s2 = await restarted.pollOnce();
    assert.equal(s2.consumedCount, 2);
    assert.equal(restarted.getConsumed().size, 1);
    assert.equal(alerts.filter((a) => a.type === 'duplicate_consumption').length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('pass 54: RPC client timeouts map to rpc_timeout (fetch and body read)', async () => {
  const fetchTimeout = createJsonRpcClient('http://localhost:8545', {
    fetchImpl: async () => {
      throw new DOMException('The operation timed out', 'TimeoutError');
    },
  });
  await assert.rejects(
    () => fetchTimeout('eth_getLogs', []),
    (err) => err.code === 'rpc_timeout',
  );
  const bodyTimeout = createJsonRpcClient('http://localhost:8545', {
    fetchImpl: async () => ({
      ok: true,
      body: {
        getReader: () => ({
          read: async () => {
            throw new DOMException('The operation was aborted', 'AbortError');
          },
        }),
      },
    }),
  });
  await assert.rejects(
    () => bodyTimeout('eth_getLogs', []),
    (err) => err.code === 'rpc_timeout',
  );
});

test('pass 54: duplicate-key state refuses; FIFO state refuses promptly', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  try {
    const chain = new FakeChain({ head: 130 });
    const statePath = join(dir, 'reader.json');
    const daemon = makeDaemon(chain, { statePath });
    await daemon.pollOnce();
    const good = readFileSync(statePath, 'utf8');
    const dup = good.replace('"chainId":97', '"chainId":97,"chainId":97');
    assert.notEqual(dup, good);
    writeFileSync(statePath, dup, { mode: 0o600 });
    assert.throws(() => makeDaemon(chain, { statePath }), /duplicate object keys/);

    // A FIFO at the state path must refuse, not block startup:
    // the non-blocking fd open + fstat gate returns at once.
    const fifoPath = join(dir, 'fifo.json');
    execFileSync('mkfifo', [fifoPath]);
    assert.throws(() => makeDaemon(chain, { statePath: fifoPath }), /not a regular file/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('pass 54: checkpoint reorg walk-back fires an alert before rescan', async () => {
  const chain = new FakeChain({ head: 130 }); // finalized 115
  const alerts = [];
  const daemon = makeDaemon(chain, { onAlert: (a) => alerts.push(a) });
  await daemon.pollOnce();
  chain.addConsumed({
    block: 120, paramsHash: '0x' + 'aa'.repeat(32), nonce: 1,
    expiry: NOW + 3600, tx: hashOf(70),
  });
  chain.head = 140; // finalized 125
  await daemon.pollOnce();
  assert.deepEqual(alerts, []);

  for (let block = 116; block <= 125; block++) chain.hashOverrides.set(block, hashOf(block + 5000));
  chain.logs = chain.logs.filter((l) => l.transactionHash !== hashOf(70));
  chain.addConsumed({
    block: 122, paramsHash: '0x' + 'bb'.repeat(32), nonce: 2,
    expiry: NOW + 3600, tx: hashOf(71),
  });
  await daemon.pollOnce();
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].type, 'checkpoint_reorg_walkback');
  assert.equal(alerts[0].fromBlock, '125');
  assert.equal(alerts[0].toBlock, '115');
  assert.equal(alerts[0].droppedConsumed, 1);
  assert.equal(alerts[0].droppedLaunched, 0);
  // No re-fire on the next poll.
  await daemon.pollOnce();
  assert.equal(alerts.length, 1);
});

test('wiring selectors pinned against cast sig', () => {
  // ~/.foundry/bin/cast sig 'permitContract()' etc.
  assert.equal(PERMIT_CONTRACT_SELECTOR, '0xe39f4dcb');
  assert.equal(CONSUMER_SELECTOR, '0xb4fd7296');
  assert.equal(AUTHORITY_PK_HASH_SELECTOR, '0x8fecf181');
});

test('wiring cross-check: every poll at the finalized block, gate opens when wired', async () => {
  const chain = new FakeChain({ head: 130 }); // finalized 115
  const daemon = makeDaemon(chain);
  await daemon.pollOnce();
  assert.equal(daemon.getConsumed().size, 0);
  assert.deepEqual(
    chain.wiringCalls.map((c) => [c.to, c.data, c.block]),
    [
      [LAUNCHPAD, PERMIT_CONTRACT_SELECTOR, '0x73'],
      [PERMIT, CONSUMER_SELECTOR, '0x73'],
      [PERMIT, AUTHORITY_PK_HASH_SELECTOR, '0x73'],
    ],
  );
  // No new blocks, checkpoint already at finalized: the check
  // still runs (a rotation/unwiring between polls must not wait
  // for the next launch to surface).
  await daemon.pollOnce();
  assert.equal(chain.wiringCalls.length, 6);
  // Uppercase configured hash is the same hash.
  const upper = makeDaemon(chain, { authorityPkHash: '0x' + 'AB'.repeat(32) });
  await upper.pollOnce();
  assert.equal(upper.getConsumed().size, 0);
  // Required option: forgetting it refuses at open, never skips.
  assert.throws(() => makeDaemon(chain, { authorityPkHash: undefined }), /authorityPkHash/);
  assert.throws(
    () => makeDaemon(chain, { authorityPkHash: '0x' + '00'.repeat(32) }),
    /authorityPkHash/,
  );
  assert.throws(() => makeDaemon(chain, { authorityPkHash: '0x1234' }), /authorityPkHash/);
});

test('wiring mismatch: each leg fails the poll, clears freshness, alerts once per episode', async () => {
  const legs = [
    ['permitContract', '0x' + '99'.repeat(20), 'launchpad.permitContract', PERMIT],
    ['consumer', '0x' + '99'.repeat(20), 'permit.consumer', LAUNCHPAD],
    ['authorityPkHash', '0x' + 'cd'.repeat(32), 'permit.authorityPkHash', AUTHORITY_PK_HASH],
  ];
  for (const [field, broken, check, expected] of legs) {
    const chain = new FakeChain({ head: 130 });
    const alerts = [];
    const daemon = makeDaemon(chain, { onAlert: (a) => alerts.push(a) });
    await daemon.pollOnce();
    assert.equal(daemon.getConsumed().size, 0, `${check}: gate open while wired`);
    chain.wiring[field] = broken;
    await assert.rejects(
      () => daemon.pollOnce(),
      (e) => e.code === 'wiring_mismatch' && e.message.includes(check),
    );
    // Freshness cleared immediately, not aged out.
    assert.equal(daemon.status().fresh.ok, false);
    assert.throws(() => daemon.getConsumed(), /not fresh/);
    assert.throws(() => daemon.getLaunched(), /not fresh/);
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].type, 'wiring_mismatch');
    assert.equal(alerts[0].check, check);
    assert.equal(alerts[0].expected, expected);
    assert.equal(alerts[0].actual, broken);
    assert.equal(alerts[0].finalizedBlock, '115');
    // Same episode: no re-alert per poll.
    await assert.rejects(() => daemon.pollOnce(), (e) => e.code === 'wiring_mismatch');
    assert.equal(alerts.length, 1, `${check}: one alert per episode`);
    // Rewired: poll succeeds, gate reopens, alarm re-arms.
    chain.wiring[field] = expected;
    await daemon.pollOnce();
    assert.equal(daemon.getConsumed().size, 0);
    chain.wiring[field] = broken;
    await assert.rejects(() => daemon.pollOnce(), (e) => e.code === 'wiring_mismatch');
    assert.equal(alerts.length, 2, `${check}: new episode alerts again`);
  }
});

test('wiring mismatch: consumer unset (zero) and malformed return words fail closed', async () => {
  // setConsumer never ran: consumer() is the zero address.
  const chain = new FakeChain({ head: 130 });
  chain.wiring.consumer = '0x' + '00'.repeat(20);
  const alerts = [];
  const daemon = makeDaemon(chain, { onAlert: (a) => alerts.push(a) });
  await assert.rejects(
    () => daemon.pollOnce(),
    (e) => e.code === 'wiring_mismatch' && /permit\.consumer/.test(e.message),
  );
  assert.throws(() => daemon.getConsumed(), /not fresh/);
  assert.equal(alerts[0].actual, '0x' + '00'.repeat(20));

  // Strict one-word decode: non-zero address padding, a short
  // return, and a non-hex return are mismatches, never waved
  // through by suffix matching.
  const malformed = [
    [`${LAUNCHPAD}:${PERMIT_CONTRACT_SELECTOR}`, '0x' + 'ff'.repeat(12) + PERMIT.slice(2)],
    [`${PERMIT}:${CONSUMER_SELECTOR}`, '0x1234'],
    [`${PERMIT}:${AUTHORITY_PK_HASH_SELECTOR}`, 'not-hex'],
    [`${PERMIT}:${AUTHORITY_PK_HASH_SELECTOR}`, AUTHORITY_PK_HASH + '00'],
  ];
  for (const [key, raw] of malformed) {
    const c = new FakeChain({ head: 130 });
    c.wiringRaw.set(key, raw);
    const seen = [];
    const d = makeDaemon(c, { onAlert: (a) => seen.push(a) });
    await assert.rejects(() => d.pollOnce(), (e) => e.code === 'wiring_mismatch');
    assert.throws(() => d.getConsumed(), /not fresh/);
    assert.equal(seen.length, 1);
    assert.match(seen[0].actual, /^malformed return/);
  }
});

test('wiring: provider disagreement on a wiring call pauses and alerts once per episode', async () => {
  const a = new FakeChain({ head: 130 });
  const b = new FakeChain({ head: 130 });
  b.wiring.consumer = '0x' + '99'.repeat(20); // b alone reports a different consumer
  const alerts = [];
  const daemon = makeDaemon(a, { rpcs: [a.rpc, b.rpc], onAlert: (x) => alerts.push(x) });
  await assert.rejects(
    () => daemon.pollOnce(),
    (e) => e.code === 'provider_disagreement' && /wiring eth_call permit\.consumer/.test(e.message),
  );
  assert.throws(() => daemon.getConsumed(), /not fresh/);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].type, 'provider_wiring_disagreement');
  assert.equal(alerts[0].to, PERMIT);
  assert.equal(alerts[0].data, CONSUMER_SELECTOR);
  await assert.rejects(() => daemon.pollOnce(), (e) => e.code === 'provider_disagreement');
  assert.equal(alerts.length, 1, 'one alert per episode');
  // Providers agree again (and wiring is right): gate opens.
  b.wiring.consumer = LAUNCHPAD;
  await daemon.pollOnce();
  assert.equal(daemon.getConsumed().size, 0);
});

test('wiring mismatch: undelivered alert persists across restart, delivered dedupes', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  try {
    const chain = new FakeChain({ head: 130 });
    chain.wiring.consumer = '0x' + '00'.repeat(20);
    const down = makeDaemon(chain, {
      statePath,
      onAlert: () => { throw new Error('webhook down'); },
    });
    await assert.rejects(() => down.pollOnce(), (e) => e.code === 'wiring_mismatch');
    assert.equal(down.status().pendingAlerts, 1);
    // Restart: the persisted pending wiring alert is accepted by
    // the state loader and retried at poll start, then the poll
    // itself re-derives the still-broken wiring without a second
    // distinct alert.
    const alerts = [];
    const wired = makeDaemon(chain, { statePath, onAlert: (a) => alerts.push(a) });
    await assert.rejects(() => wired.pollOnce(), (e) => e.code === 'wiring_mismatch');
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].type, 'wiring_mismatch');
    assert.equal(wired.status().pendingAlerts, 0);
    await assert.rejects(() => wired.pollOnce(), (e) => e.code === 'wiring_mismatch');
    assert.equal(alerts.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('pass 59: metadata disagreement gates issuance/tokens only; recovery succeeds; heal reopens', async () => {
  const a = new FakeChain({ head: 130 }); // finalized 115
  const b = new FakeChain({ head: 130 });
  const alerts = [];
  const daemon = makeDaemon(a, {
    rpcs: [a.rpc, b.rpc],
    onAlert: (x) => alerts.push(x),
  });
  await daemon.pollOnce();
  assert.equal(daemon.status().launchedFresh, true);

  // A live permit issued while the index is complete, wired to
  // the real daemon gates exactly as production wires them.
  const owner = TEST_ADDRESSES[0].toLowerCase();
  const api = createPermitApi({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    log: new IssuanceLog(),
    nowSeconds: () => NOW,
    getConsumed: () => daemon.getConsumed(),
    getLaunched: () => daemon.getLaunched(),
  });
  const permitBody = (overrides = {}, purpose) => withOwnershipProof({
    name: 'Quantum Cat',
    symbol: 'QCAT',
    totalSupply: '1000000000000000000000000000',
    creator: owner,
    launcher: owner,
    metadataHash: '0x' + 'cd'.repeat(32),
    ...overrides,
  }, { chainId: CHAIN_ID, permitAddress: PERMIT, now: NOW, purpose });
  const issued = await api.handle({
    method: 'POST', path: '/permits', body: permitBody(),
  });
  assert.equal(issued.status, 201);

  // A launch finalizes whose metadata the providers disagree on.
  for (const chain of [a, b]) {
    chain.addLaunched({
      block: 118, paramsHash: '0x' + 'aa'.repeat(32), nonce: 7, tx: hashOf(59),
    });
    chain.head = 133; // finalized 118
  }
  b.metadata.set(TOKEN, { name: 'Quantum Cat', symbol: 'FAKE' });
  const s = await daemon.pollOnce();
  assert.equal(s.launchedIncomplete, true);
  assert.equal(s.consumedFresh, true);
  assert.equal(s.launchedFresh, false);
  assert.equal(alerts.filter((x) => x.type === 'provider_metadata_disagreement').length, 1);
  // Consumed serves; launched throws.
  assert.equal(daemon.getConsumed().size, 0);
  assert.throws(() => daemon.getLaunched(), /launched index incomplete/);
  // Issuance and the token listing are 503; recovery of the live
  // permit (consumed set only) still succeeds.
  const issuance = await api.handle({
    method: 'POST', path: '/permits',
    body: permitBody({ name: 'Quantum Dog', symbol: 'QDOG' }),
  });
  assert.equal(issuance.status, 503);
  assert.equal(issuance.json.error.code, 'upstream_unavailable');
  const tokens = await api.handle({ method: 'GET', path: '/tokens' });
  assert.equal(tokens.status, 503);
  const recovered = await api.handle({
    method: 'POST', path: '/permits/recover', body: permitBody({}, 'recover'),
  });
  assert.equal(recovered.status, 200);
  assert.equal(recovered.json.recovered, true);
  assert.deepEqual(recovered.json.permit, issued.json.permit);

  // A second poll under the same disagreement does not re-alert
  // (the episode key is kept while the index is incomplete).
  await daemon.pollOnce();
  assert.equal(alerts.filter((x) => x.type === 'provider_metadata_disagreement').length, 1);
  assert.equal(daemon.status().launchedIncomplete, true);

  // Providers agree again: the next poll fills only the missing
  // metadata, clears the flag, and both gates open.
  b.metadata.set(TOKEN, { name: 'Quantum Cat', symbol: 'QCAT' });
  const healed = await daemon.pollOnce();
  assert.equal(healed.launchedIncomplete, false);
  assert.equal(healed.launchedFresh, true);
  assert.equal(daemon.getLaunched().length, 1);
  assert.equal((await api.handle({ method: 'GET', path: '/tokens' })).status, 200);

  // Wiring mismatch still blocks BOTH gates (it impeaches the
  // consumed set, unlike metadata).
  a.wiring.consumer = '0x' + '99'.repeat(20);
  b.wiring.consumer = '0x' + '99'.repeat(20);
  await assert.rejects(
    () => daemon.pollOnce(),
    (e) => e.code === 'wiring_mismatch',
  );
  assert.equal(daemon.status().consumedFresh, false);
  assert.throws(() => daemon.getConsumed(), /not fresh/);
  assert.throws(() => daemon.getLaunched(), /not fresh/);
});

test('pass 59: incomplete state restarts, extra metadata refuses, reorg dropping the bad token clears', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  try {
    const chain = new FakeChain({ head: 130 }); // finalized 115
    const daemon = makeDaemon(chain, { statePath });
    await daemon.pollOnce(); // checkpoint 115, complete
    // Launch a token with no name()/symbol() answer: metadata
    // fetch reverts, the poll commits incomplete.
    const badToken = '0x5555555555555555555555555555555555555555';
    chain.addLaunched({
      block: 118, token: badToken, paramsHash: '0x' + 'aa'.repeat(32),
      nonce: 1, tx: hashOf(60),
    });
    chain.head = 133; // finalized 118
    const s = await daemon.pollOnce();
    assert.equal(s.launchedIncomplete, true);
    assert.equal(s.missingMetadataCount, 1);
    assert.equal(daemon.getConsumed().size, 0);
    assert.throws(() => daemon.getLaunched(), /launched index incomplete/);
    // The persisted state is the metadata-subset shape.
    const persisted = JSON.parse(readFileSync(statePath, 'utf8'));
    assert.equal(persisted.launchedEvents.length, 1);
    assert.deepEqual(persisted.metadata, {});

    // Restart loads it incomplete (gate closed until first poll,
    // then consumed serves and launched stays gated).
    const restarted = makeDaemon(chain, { statePath });
    assert.equal(restarted.status().launchedIncomplete, true);
    assert.equal(restarted.status().missingMetadataCount, 1);
    assert.throws(() => restarted.getConsumed(), /not fresh/);
    await restarted.pollOnce();
    assert.equal(restarted.getConsumed().size, 0);
    assert.throws(() => restarted.getLaunched(), /launched index incomplete/);

    // Extra metadata (a token that never launched) is still
    // corruption and refuses, subset acceptance notwithstanding.
    const extra = structuredClone(persisted);
    extra.metadata[TOKEN] = { name: 'Ghost', symbol: 'GHOST' };
    writeFileSync(statePath, JSON.stringify(extra), { mode: 0o600 });
    assert.throws(() => makeDaemon(chain, { statePath }), /unlaunched token/);
    writeFileSync(statePath, JSON.stringify(persisted), { mode: 0o600 });

    // Reorg drops the bad token: walk back to 115, rescan finds
    // no launch, and the incomplete flag clears.
    const daemon2 = makeDaemon(chain, { statePath });
    await daemon2.pollOnce();
    assert.equal(daemon2.status().launchedIncomplete, true);
    chain.logs = chain.logs.filter((l) => l.transactionHash !== hashOf(60));
    chain.hashOverrides.set(118, hashOf(9998));
    const cleared = await daemon2.pollOnce();
    assert.equal(cleared.launchedIncomplete, false);
    assert.equal(cleared.launchedCount, 0);
    assert.deepEqual(daemon2.getLaunched(), []);
    assert.equal(daemon2.getConsumed().size, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('pass 59: group/other-writable state file or parent refuses; symlink refuses; 0o644 loads', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  try {
    const chain = new FakeChain({ head: 130 });
    await makeDaemon(chain, { statePath }).pollOnce();
    assert.equal(statSync(statePath).mode & 0o777, 0o600);
    // Legacy readable-but-not-writable state still loads.
    chmodSync(statePath, 0o644);
    await makeDaemon(chain, { statePath }).pollOnce();
    // Group/other write on the file refuses before reading.
    for (const mode of [0o666, 0o620, 0o602]) {
      chmodSync(statePath, mode);
      assert.throws(
        () => makeDaemon(chain, { statePath }),
        /group\/other write access; chmod 600/,
        `mode ${mode.toString(8)}`,
      );
    }
    chmodSync(statePath, 0o600);
    // Group/other-writable parent directory refuses too (the
    // state file could be replaced under the daemon).
    for (const mode of [0o777, 0o775, 0o757]) {
      chmodSync(dir, mode);
      assert.throws(
        () => makeDaemon(chain, { statePath }),
        /group\/other write access; chmod 755/,
        `dir mode ${mode.toString(8)}`,
      );
    }
    chmodSync(dir, 0o700);
    // A symlink at the state path refuses, target or not.
    const linkPath = join(dir, 'link.json');
    symlinkSync(statePath, linkPath);
    assert.throws(() => makeDaemon(chain, { statePath: linkPath }), /must not be a symlink/);
    const brokenPath = join(dir, 'broken.json');
    symlinkSync(join(dir, 'no-such-target.json'), brokenPath);
    assert.throws(() => makeDaemon(chain, { statePath: brokenPath }), /must not be a symlink/);
    // The real file is untouched and still loads.
    await makeDaemon(chain, { statePath }).pollOnce();
  } finally {
    chmodSync(dir, 0o700);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('pass 59: empty token name/symbol commits incomplete and restarts incomplete', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-reader-'));
  const statePath = join(dir, 'reader.json');
  try {
    const chain = new FakeChain({ head: 130 });
    chain.metadata.set(TOKEN, { name: '', symbol: '' });
    chain.addLaunched({
      block: 110, paramsHash: '0x' + 'aa'.repeat(32), nonce: 1, tx: hashOf(61),
    });
    const daemon = makeDaemon(chain, { statePath });
    const s = await daemon.pollOnce();
    assert.equal(s.launchedIncomplete, true);
    assert.equal(daemon.getConsumed().size, 0);
    assert.throws(() => daemon.getLaunched(), /launched index incomplete/);
    const restarted = makeDaemon(chain, { statePath });
    assert.equal(restarted.status().launchedIncomplete, true);
    await restarted.pollOnce();
    assert.equal(restarted.getConsumed().size, 0);
    assert.throws(() => restarted.getLaunched(), /launched index incomplete/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
