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
        name: 'Cat', symbol: 'CAT', totalSupply: String(10n ** 21n),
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

test('pass 48: RPC dupes via trailing dot / loopback alias refuse; server errors logged', async () => {
  for (const urls of [
    'https://rpc.example.com,https://rpc.example.com./',
    'http://127.0.0.1:8545,http://localhost:8545',
    'http://[::1]:8545,http://localhost:8545',
  ]) {
    assert.throws(
      () => parseServiceConfig({ ...BASE_ENV, PQ_RPC_URLS: urls }),
      /duplicates/,
      urls,
    );
  }
  // Distinct providers, and a lone trailing-dot spelling, still parse.
  assert.equal(
    parseServiceConfig({
      ...BASE_ENV,
      PQ_RPC_URLS: 'https://rpc.example.com./,https://rpc2.example.com',
    }).rpcUrls.length,
    2,
  );

  // The bind-error listener must not linger after a successful
  // listen swallowing the first server error: post-listen errors
  // are logged and the server keeps serving.
  const { dir, path } = tmpSeed();
  const errors = [];
  const runtime = createPermitServiceRuntime(
    parseServiceConfig({
      ...BASE_ENV,
      PQ_SEED_FILE: path,
      PQ_LOG_PATH: join(dir, 'log.jsonl'),
      PQ_STATE_PATH: join(dir, 'state.json'),
    }),
    {
      rpcsOverride: [async () => { throw new Error('provider down'); }],
      logger: { log() {}, error: (m) => errors.push(m) },
    },
  );
  await runtime.listen();
  try {
    runtime.service.server.emit('error', Object.assign(new Error('accept failed'), { code: 'EMFILE' }));
    assert.ok(
      errors.some((m) => m.includes('http server error') && m.includes('EMFILE')),
      errors.join(' | '),
    );
    assert.equal(runtime.service.server.listening, true);
  } finally {
    await runtime.shutdown();
  }
});

test('pass 51 config: confirmations/staleness/poll caps refuse invariant-breaking values', () => {
  // Over the tightened maxima: refused even though each is a
  // well-formed integer the old timer-overflow bounds accepted.
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_CONFIRMATIONS: '101' }),
    /PQ_CONFIRMATIONS must be in \[1, 100\]/,
  );
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_STALENESS_MS: '1800001' }),
    /PQ_STALENESS_MS must be in \[1000, 1800000\]/,
  );
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_POLL_MS: '300001' }),
    /PQ_POLL_MS must be in \[1000, 300000\]/,
  );
  // The maxima themselves still parse (with the freshness-gate
  // inequality satisfied).
  const atCaps = parseServiceConfig({
    ...BASE_ENV,
    PQ_CONFIRMATIONS: '100',
    PQ_STALENESS_MS: '1800000',
    PQ_POLL_MS: '300000',
  });
  assert.equal(atCaps.confirmations, 100);
  assert.equal(atCaps.stalenessMs, 1_800_000);
  assert.equal(atCaps.pollMs, 300_000);
});

test('pass 51: PQ_RESERVED_NAMES_FILE collision-checked, bad shape refuses startup', async () => {
  // Path collision with another file role, like snapshot/seed.
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_RESERVED_NAMES_FILE: BASE_ENV.PQ_LOG_PATH }),
    /same file/,
  );
  const { dir, path } = tmpSeed();
  const quiet = { log() {}, error() {} };
  const baseEnv = {
    ...BASE_ENV,
    PQ_SEED_FILE: path,
    PQ_LOG_PATH: join(dir, 'log.jsonl'),
    PQ_STATE_PATH: join(dir, 'state.json'),
  };
  const reservedPath = join(dir, 'reserved-names.json');
  const env = { ...baseEnv, PQ_RESERVED_NAMES_FILE: reservedPath };
  assert.equal(parseServiceConfig(env).reservedNamesFile, reservedPath);
  // Malformed shapes refuse runtime startup (fail-closed), before
  // anything listens.
  for (const bad of [
    'not json',
    '{"name":"Quantum Cat","symbol":"QCAT"}',
    '[{"name":"Quantum Cat"}]',
    '[{"name":42,"symbol":"QCAT"}]',
    '[{"name":"Quantum Cat","symbol":"QCAT","token":"0x0"}]',
    '[{"name":"","symbol":"QCAT"}]',
    '[null]',
  ]) {
    writeFileSync(reservedPath, bad);
    assert.throws(
      () => createPermitServiceRuntime(parseServiceConfig(env), { logger: quiet }),
      /PQ_RESERVED_NAMES_FILE/,
      bad,
    );
  }
  // A well-formed export starts; screening effect itself is covered
  // by the permit_api extraLaunched test.
  writeFileSync(reservedPath, '[{"name":"Quantum Cat","symbol":"QCAT"}]');
  const runtime = createPermitServiceRuntime(parseServiceConfig(env), {
    rpcsOverride: [async () => { throw new Error('provider down'); }],
    logger: quiet,
  });
  await runtime.listen();
  try {
    const health = await fetch(`http://127.0.0.1:${runtime.service.server.address().port}/health`);
    assert.equal(health.status, 200);
  } finally {
    await runtime.shutdown();
  }
});

test('pass 53: reserved-names duplicate keys, runtime mainnet guard, RPC trailing-slash dedupe', () => {
  const { dir, path } = tmpSeed();
  const quiet = { log() {}, error() {} };
  const reservedPath = join(dir, 'reserved-names.json');
  const env = {
    ...BASE_ENV,
    PQ_SEED_FILE: path,
    PQ_LOG_PATH: join(dir, 'log.jsonl'),
    PQ_STATE_PATH: join(dir, 'state.json'),
    PQ_RESERVED_NAMES_FILE: reservedPath,
  };
  // Duplicate "name" key: JSON.parse would keep the last and
  // screen the wrong pair.
  writeFileSync(reservedPath, '[{"name":"Quantum Cat","name":"Fake","symbol":"QCAT"}]');
  assert.throws(
    () => createPermitServiceRuntime(parseServiceConfig(env), { logger: quiet }),
    /duplicate object keys/,
  );
  // Hand-built mainnet config without allowMainnet refuses at
  // runtime construction, not just in env parsing.
  const config = parseServiceConfig({ ...BASE_ENV, PQ_SEED_FILE: path });
  assert.throws(
    () => createPermitServiceRuntime({ ...config, chainId: 56, allowMainnet: false }, { logger: quiet }),
    /mainnet/,
  );
  assert.throws(
    () => createPermitServiceRuntime({ ...config, chainId: 1 }, { logger: quiet }),
    /not a supported chain/,
  );
  // Trailing-slash spellings of one RPC endpoint are duplicates.
  assert.throws(
    () => parseServiceConfig({
      ...BASE_ENV,
      PQ_RPC_URLS: 'https://a.example.com/api,https://a.example.com/api/',
    }),
    /duplicates/,
  );
});

test('pass 54: PQ_RPC_URLS provider count capped at 8', () => {
  const urls = (n) =>
    Array.from({ length: n }, (_, i) => `https://rpc${i}.example.com`).join(',');
  assert.equal(parseServiceConfig({ ...BASE_ENV, PQ_RPC_URLS: urls(8) }).rpcUrls.length, 8);
  assert.throws(
    () => parseServiceConfig({ ...BASE_ENV, PQ_RPC_URLS: urls(9) }),
    /PQ_RPC_URLS must list at most 8 endpoints/,
  );
});

test('runtime: reader wiring cross-check uses config authority hash and addresses', async () => {
  const { dir, path } = tmpSeed();
  const config = parseServiceConfig({
    ...BASE_ENV,
    PQ_SEED_FILE: path,
    PQ_LOG_PATH: join(dir, 'log.jsonl'),
    PQ_STATE_PATH: join(dir, 'state.json'),
  });
  // Fake chain wired exactly as config says, except the on-chain
  // authority hash the test flips: the daemon must receive
  // config.authorityPkHash (and the config addresses) or this
  // poll cannot distinguish right wiring from wrong.
  const addrWord = (a) => '0x' + '00'.repeat(12) + a.toLowerCase().slice(2);
  let onChainHash = '0x' + 'cd'.repeat(32);
  const rpc = async (method, params) => {
    switch (method) {
      case 'eth_chainId':
        return '0x61'; // 97
      case 'eth_blockNumber':
        return '0x' + (1000 + config.confirmations).toString(16);
      case 'eth_getBlockByNumber':
        return {
          number: params[0],
          hash: '0x' + '11'.repeat(32),
          timestamp: '0x' + Math.floor(Date.now() / 1000).toString(16),
        };
      case 'eth_getLogs':
        return [];
      case 'eth_call': {
        const { to, data } = params[0];
        if (data === '0xe39f4dcb') return addrWord(config.permitAddress);
        if (data === '0xb4fd7296') return addrWord(config.launchpadAddress);
        if (data === '0x8fecf181') return onChainHash;
        throw new Error(`unexpected eth_call ${to} ${data}`);
      }
      default:
        throw new Error(`unexpected method ${method}`);
    }
  };
  const errors = [];
  const runtime = createPermitServiceRuntime(config, {
    rpcsOverride: [rpc],
    logger: { log() {}, error: (m) => errors.push(m) },
  });
  await assert.rejects(
    () => runtime.daemon.pollOnce(),
    (e) => e.code === 'wiring_mismatch' && /permit\.authorityPkHash/.test(e.message),
  );
  assert.throws(() => runtime.daemon.getConsumed(), /not fresh/);
  assert.ok(errors.some((m) => m.includes('wiring_mismatch')));
  onChainHash = config.authorityPkHash;
  await runtime.daemon.pollOnce();
  assert.equal(runtime.daemon.getConsumed().size, 0);
});
