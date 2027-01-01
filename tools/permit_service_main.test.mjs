import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  createPermitServiceRuntime,
  parseServiceConfig,
  readSeedFile,
} from './permit_service_main.mjs';
import { TEST_ADDRESSES, withOwnershipProof } from './permit_proof_test_helper.mjs';

// Chapel deployment values; the test seed (0x11 x 32) derives this hash.
const BASE_ENV = {
  PQ_CHAIN_ID: '97',
  PQ_PERMIT_ADDRESS: '0x431CD7ccd0CC31561024D4A76817E35380992769',
  PQ_LAUNCHPAD_ADDRESS: '0x4E3562a9974Bff01b578014Be61887721cc082Dc',
  PQ_AUTHORITY_PK_HASH: '0x487c336e0d565589a64585bb6f9d2edb7698ec52411e1268c1422bd39b8cc3bf',
  PQ_START_BLOCK: '1000',
  PQ_RPC_URLS: 'https://rpc.example.com,https://rpc2.example.com',
  PQ_SEED_FILE: '/tmp/seed',
  PQ_LOG_PATH: '/tmp/log.jsonl',
  PQ_STATE_PATH: '/tmp/state.json',
  PQ_PORT: '0',
  PQ_ALLOW_TEST_SEED: '1',
};

function tmpSeed(hex = '11'.repeat(32), mode = 0o600) {
  const dir = mkdtempSync(join(tmpdir(), 'pq-main-'));
  const path = join(dir, 'seed.hex');
  writeFileSync(path, `0x${hex}\n`, { mode });
  chmodSync(path, mode);
  return { dir, path };
}

test('config: valid env parses with defaults', () => {
  const config = parseServiceConfig(BASE_ENV);
  assert.equal(config.chainId, 97);
  assert.equal(config.host, '127.0.0.1');
  assert.equal(config.rpcUrls.length, 2);
  assert.equal(config.confirmations, 15);
});

test('config: mainnet, unknown vars, dup/plaintext RPC, tight staleness refuse', () => {
  assert.throws(() => parseServiceConfig({ ...BASE_ENV, PQ_CHAIN_ID: '56' }), /mainnet/);
  assert.equal(parseServiceConfig({ ...BASE_ENV, PQ_CHAIN_ID: '56', PQ_ALLOW_MAINNET: '1' }).chainId, 56);
  assert.throws(() => parseServiceConfig({ ...BASE_ENV, PQ_ALLOW_MAINNETT: '1' }), /unknown variable/);
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_RPC_URLS: 'https://a.example.com,https://a.example.com' }),
    /duplicates/,
  );
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_RPC_URLS: 'http://rpc.example.com' }),
    /https/,
  );
  assert.equal(
    parseServiceConfig({ ...BASE_ENV, PQ_RPC_URLS: 'http://127.0.0.1:8545' }).rpcUrls.length,
    1,
  );
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_STALENESS_MS: '30000' }),
    /freshness gate never opens/,
  );
  assert.throws(() => parseServiceConfig({ ...BASE_ENV, PQ_SEED_FILE: '' }), /required/);
});

test('pass 25 config: chain allowlist, normalized RPC dupes, path collisions, public bind', () => {
  // Unsupported chain refused even though only 56 was gated before.
  assert.throws(() => parseServiceConfig({ ...BASE_ENV, PQ_CHAIN_ID: '1' }), /not a supported chain/);
  assert.equal(parseServiceConfig({ ...BASE_ENV, PQ_CHAIN_ID: '31337' }).chainId, 31337);
  // Duplicates that only appear after URL normalization.
  assert.throws(
    () => parseServiceConfig({
      ...BASE_ENV,
      PQ_RPC_URLS: 'https://a.example.com,https://A.example.com:443/',
    }),
    /duplicates/,
  );
  assert.throws(
    () => parseServiceConfig({
      ...BASE_ENV,
      PQ_RPC_URLS: 'https://a.example.com/rpc#one,https://a.example.com/rpc#two',
    }),
    /duplicates/,
  );
  // IPv6 loopback http is legitimate (hostname keeps brackets).
  assert.equal(
    parseServiceConfig({ ...BASE_ENV, PQ_RPC_URLS: 'http://[::1]:8545' }).rpcUrls.length,
    1,
  );
  // Zero confirmations = no finality.
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_CONFIRMATIONS: '0' }),
    /PQ_CONFIRMATIONS/,
  );
  // File-role collisions, incl. resolved aliases and .tmp siblings.
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_LOG_PATH: '/tmp/x', PQ_STATE_PATH: '/tmp/./x' }),
    /same file/,
  );
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_SNAPSHOT_PATH: BASE_ENV.PQ_SEED_FILE }),
    /same file/,
  );
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_LOG_PATH: `${BASE_ENV.PQ_STATE_PATH}.tmp` }),
    /same file/,
  );
  // Non-loopback bind needs explicit confirm; loopback forms pass.
  assert.throws(() => parseServiceConfig({ ...BASE_ENV, PQ_HOST: '0.0.0.0' }), /PQ_ALLOW_PUBLIC_BIND/);
  assert.equal(
    parseServiceConfig({ ...BASE_ENV, PQ_HOST: '0.0.0.0', PQ_ALLOW_PUBLIC_BIND: '1' }).host,
    '0.0.0.0',
  );
  assert.equal(parseServiceConfig({ ...BASE_ENV, PQ_HOST: '::1' }).host, '::1');
  assert.equal(parseServiceConfig({ ...BASE_ENV, PQ_HOST: '127.0.0.2' }).host, '127.0.0.2');
});

test('seed file: permission, symlink and shape guards', () => {
  const { dir, path } = tmpSeed();
  assert.equal(readSeedFile(path).length, 32);
  chmodSync(path, 0o644);
  assert.throws(() => readSeedFile(path), /chmod 600/);
  chmodSync(path, 0o600);
  const link = join(dir, 'link.hex');
  symlinkSync(path, link);
  assert.throws(() => readSeedFile(link), /symlink/);
  const short = tmpSeed('abcd');
  assert.throws(() => readSeedFile(short.path), /32 bytes/);
});

test('runtime: wrong seed hash and unconfirmed test seed refuse startup', () => {
  const { dir, path } = tmpSeed();
  const env = {
    ...BASE_ENV,
    PQ_SEED_FILE: path,
    PQ_LOG_PATH: join(dir, 'log.jsonl'),
    PQ_STATE_PATH: join(dir, 'state.json'),
  };
  assert.throws(
    () => createPermitServiceRuntime(parseServiceConfig({ ...env, PQ_ALLOW_TEST_SEED: '0' })),
    /test seed/,
  );
  assert.throws(
    () => createPermitServiceRuntime(parseServiceConfig({
      ...env,
      PQ_AUTHORITY_PK_HASH: `0x${'00'.repeat(32)}`,
    })),
    /not PQ_AUTHORITY_PK_HASH/,
  );
});

test('runtime: listens, health ok, issuance fail-closed while reader stale', async () => {
  const { dir, path } = tmpSeed();
  const config = parseServiceConfig({
    ...BASE_ENV,
    PQ_SEED_FILE: path,
    PQ_LOG_PATH: join(dir, 'log.jsonl'),
    PQ_STATE_PATH: join(dir, 'state.json'),
    PQ_SNAPSHOT_PATH: join(dir, 'snapshot.json'),
  });
  const quiet = { log() {}, error() {} };
  const runtime = createPermitServiceRuntime(config, {
    rpcsOverride: [async () => { throw new Error('provider down'); }],
    logger: quiet,
  });
  const address = await runtime.listen();
  try {
    const base = `http://127.0.0.1:${address.port}`;
    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).ok, true);
    const pk = await fetch(`${base}/authority-pk`);
    assert.equal(pk.status, 200);
    const posted = await fetch(`${base}/permits`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(withOwnershipProof({
        name: 'Cat', symbol: 'CAT', totalSupply: '1000',
        creator: TEST_ADDRESSES[0],
        launcher: TEST_ADDRESSES[0],
        metadataHash: `0x${'ab'.repeat(32)}`,
      }, {
        chainId: 97,
        permitAddress: BASE_ENV.PQ_PERMIT_ADDRESS,
        now: Math.floor(Date.now() / 1000),
      })),
    });
    // Reader never completed a finalized scan: 503, nothing signed.
    assert.equal(posted.status, 503);
    assert.equal(runtime.service.store.log.entries.length, 0);
  } finally {
    // Shutdown is idempotent by promise (pass 25): a second call
    // returns the same in-flight shutdown instead of resolving
    // early (which let a second signal exit before the final
    // snapshot publish).
    const first = runtime.shutdown();
    assert.equal(runtime.shutdown(), first);
    await first;
  }
});

test('pass 25 runtime: log path symlinked to the seed file refuses startup', () => {
  const { dir, path } = tmpSeed();
  const logLink = join(dir, 'log.jsonl');
  symlinkSync(path, logLink);
  const config = parseServiceConfig({
    ...BASE_ENV,
    PQ_SEED_FILE: path,
    PQ_LOG_PATH: logLink,
    PQ_STATE_PATH: join(dir, 'state.json'),
  });
  assert.throws(() => createPermitServiceRuntime(config), /same file/);
});

test('pass 30 runtime: unknown options, snapshot refusal, listen/shutdown serialization', async () => {
  const { dir, path } = tmpSeed();
  const quiet = { log() {}, error() {} };
  const baseEnv = {
    ...BASE_ENV,
    PQ_SEED_FILE: path,
    PQ_LOG_PATH: join(dir, 'log.jsonl'),
    PQ_STATE_PATH: join(dir, 'state.json'),
  };
  assert.throws(
    () => createPermitServiceRuntime(parseServiceConfig(baseEnv), { rpcOverride: [] }),
    /unknown createPermitServiceRuntime option/,
  );
  assert.throws(
    () => createPermitServiceRuntime(parseServiceConfig(baseEnv), { logger: {} }),
    /logger must provide/,
  );
  assert.equal(parseServiceConfig({ ...baseEnv, PQ_HOST: '[::1]' }).host, '::1');
  assert.equal(parseServiceConfig({ ...baseEnv, PQ_HOST: 'LOCALHOST' }).host, 'localhost');

  // A configured snapshot that cannot publish refuses startup
  // before anything listens or polls; fixing the path and
  // retrying listen() on the same runtime then succeeds.
  const snapDir = join(dir, 'snapshots');
  const snapshotPath = join(snapDir, 'snapshot.json');
  const config = parseServiceConfig({ ...baseEnv, PQ_SNAPSHOT_PATH: snapshotPath });
  let rpcCalls = 0;
  const runtime = createPermitServiceRuntime(config, {
    rpcsOverride: [async () => { rpcCalls += 1; throw new Error('provider down'); }],
    logger: quiet,
  });
  await assert.rejects(() => runtime.listen(), /ENOENT/);
  assert.equal(runtime.service.server.listening, false);
  assert.equal(rpcCalls, 0, 'reader must not poll behind a refused startup');
  mkdirSync(snapDir);
  const address = await runtime.listen();
  assert.ok(address.port > 0);
  await runtime.shutdown();

  // Concurrent listen() is one bind, one log line, one snapshot
  // timer: nothing keeps publishing after shutdown.
  const dir2 = mkdtempSync(join(tmpdir(), 'pq-main-'));
  const snap2 = join(dir2, 'snapshot.json');
  const logs = [];
  const runtime2 = createPermitServiceRuntime(
    parseServiceConfig({
      ...baseEnv,
      PQ_LOG_PATH: join(dir2, 'log.jsonl'),
      PQ_STATE_PATH: join(dir2, 'state.json'),
      PQ_SNAPSHOT_PATH: snap2,
      PQ_SNAPSHOT_MS: '1000',
    }),
    {
      rpcsOverride: [async () => { throw new Error('provider down'); }],
      logger: { log: (m) => logs.push(m), error() {} },
    },
  );
  const [a1, a2] = await Promise.all([runtime2.listen(), runtime2.listen()]);
  assert.equal(a1.port, a2.port);
  assert.equal(logs.filter((m) => m.includes('listening')).length, 1);
  await runtime2.shutdown();
  const mtime = statSync(snap2).mtimeMs;
  await new Promise((resolve) => setTimeout(resolve, 1200));
  assert.equal(statSync(snap2).mtimeMs, mtime, 'no snapshot timer may survive shutdown');

  // Shutdown during an in-flight listen settles both promises and
  // leaves nothing listening (previously listen hung forever).
  const dir3 = mkdtempSync(join(tmpdir(), 'pq-main-'));
  const runtime3 = createPermitServiceRuntime(
    parseServiceConfig({
      ...baseEnv,
      PQ_LOG_PATH: join(dir3, 'log.jsonl'),
      PQ_STATE_PATH: join(dir3, 'state.json'),
    }),
    {
      rpcsOverride: [async () => { throw new Error('provider down'); }],
      logger: quiet,
    },
  );
  const listenPromise = runtime3.listen();
  const shutdownPromise = runtime3.shutdown();
  await Promise.all([listenPromise, shutdownPromise]);
  assert.equal(runtime3.service.server.listening, false);
});
