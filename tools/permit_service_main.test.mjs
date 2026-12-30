import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  createPermitServiceRuntime,
  parseServiceConfig,
  readSeedFile,
} from './permit_service_main.mjs';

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
      body: JSON.stringify({
        name: 'Cat', symbol: 'CAT', totalSupply: '1000',
        creator: '0x0000000000000000000000000000000000000001',
        launcher: '0x0000000000000000000000000000000000000001',
        metadataHash: `0x${'ab'.repeat(32)}`,
      }),
    });
    // Reader never completed a finalized scan: 503, nothing signed.
    assert.equal(posted.status, 503);
    assert.equal(runtime.service.store.log.entries.length, 0);
  } finally {
    await runtime.shutdown();
  }
});
