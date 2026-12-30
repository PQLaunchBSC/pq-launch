#!/usr/bin/env node
// Production process entrypoint for permit issuance (item 2/4, pass 21).
//
// Until now every piece existed but nothing composed them: the reader
// daemon, the durable issuance log, the permit API, the HTTP adapter
// and the ML-DSA-65 signer were only ever wired together inside tests.
// An operator hand-wiring them at deploy time is exactly where a
// fail-open mistake happens (empty readers, wrong seed, mainnet by
// typo), so this module is the one composition, configured only via
// PQ_* environment variables, refusing to start on anything ambiguous:
//
//   PQ_CHAIN_ID, PQ_PERMIT_ADDRESS, PQ_LAUNCHPAD_ADDRESS,
//   PQ_AUTHORITY_PK_HASH, PQ_START_BLOCK, PQ_RPC_URLS (comma list),
//   PQ_SEED_FILE, PQ_LOG_PATH, PQ_STATE_PATH          (required)
//   PQ_HOST (127.0.0.1), PQ_PORT (8787), PQ_CONFIRMATIONS (15),
//   PQ_STALENESS_MS (300000), PQ_POLL_MS (15000),
//   PQ_ALERT_WEBHOOK_URL, PQ_SNAPSHOT_PATH, PQ_SNAPSHOT_MS (60000),
//   PQ_ALLOW_MAINNET, PQ_ALLOW_TEST_SEED               (optional)
//
// Fail-closed choices, deliberate:
// - Unknown PQ_* variables throw: a typo'd PQ_ALLOW_MAINNETT=1 must
//   not silently mean "not set", and a typo'd required name already
//   fails as missing — the unknown check catches the rest.
// - Chain 56 requires PQ_ALLOW_MAINNET=1 (same guard as the deploy
//   script, pass 13). The public test seed (0x11 x 32, pinned on
//   Chapel) requires PQ_ALLOW_TEST_SEED=1 and is refused on mainnet
//   even then; an all-zero seed is always refused.
// - The seed is read from a file, never an env var (env leaks via
//   /proc, crash dumps and `docker inspect`). The file must not be a
//   symlink and must have no group/other permission bits. The seed
//   buffer is zeroed after keygen; only the derived secret key lives
//   in memory, and neither is ever logged.
// - The derived authority public key must hash to
//   PQ_AUTHORITY_PK_HASH before anything listens: serving permits
//   signed by the wrong key would burn every launcher's rate-limit
//   slot on signatures LaunchPermit rejects. A sign+verify self-test
//   runs at startup for the same reason.
// - RPC and webhook URLs must be https (http only for loopback):
//   a plaintext RPC lets a network attacker feed the reader a fake
//   chain view. URLs are never logged (they may carry API keys).
// - The staleness bound must exceed confirmations x 3s + poll
//   interval, or the pass-20 finalized-block age gate can never open
//   and the service would 503 forever with no obvious cause.
// - Alerts always go to stderr; the optional webhook is in addition,
//   and a webhook failure throws back into the daemon so its
//   at-least-once delivery retries instead of dropping the alarm.
// - SIGTERM/SIGINT stop polling, close the HTTP server (forced after
//   5s), publish a final snapshot if configured, and exit 0. Issuance
//   is fail-closed until the reader is fresh, so listening before
//   the first poll completes is safe: POST /permits answers 503.
//
// No TLS in-process and the default bind is loopback: terminate TLS
// and per-IP rate limits at the reverse proxy (pass 9).

import { lstatSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

import {
  keygen,
  sign as mldsaSign,
  verify as mldsaVerify,
  publicKeyToBlob65,
  hexToBytes as mldsaHexToBytes,
  bytesToHex as mldsaBytesToHex,
} from '../vendor-verity/js/mldsa65.js';
import { keccak256, bytesToHex } from './keccak.mjs';
import { createPermitService } from './permit_http_server.mjs';
import { createJsonRpcClient, createReaderDaemon } from './reader_daemon.mjs';

const KNOWN_VARS = new Set([
  'PQ_CHAIN_ID', 'PQ_PERMIT_ADDRESS', 'PQ_LAUNCHPAD_ADDRESS',
  'PQ_AUTHORITY_PK_HASH', 'PQ_START_BLOCK', 'PQ_RPC_URLS',
  'PQ_SEED_FILE', 'PQ_LOG_PATH', 'PQ_STATE_PATH',
  'PQ_HOST', 'PQ_PORT', 'PQ_CONFIRMATIONS', 'PQ_STALENESS_MS',
  'PQ_POLL_MS', 'PQ_ALERT_WEBHOOK_URL', 'PQ_SNAPSHOT_PATH',
  'PQ_SNAPSHOT_MS', 'PQ_ALLOW_MAINNET', 'PQ_ALLOW_TEST_SEED',
]);

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HASH32 = /^0x[0-9a-fA-F]{64}$/;
// Public fixture seed pinned on Chapel; anyone can sign with it.
const TEST_SEED_BYTE = 0x11;

function fail(message) {
  throw new TypeError(`permit service config: ${message}`);
}

function required(env, name) {
  const value = env[name];
  if (value === undefined || value.trim() === '') fail(`${name} is required`);
  return value.trim();
}

function parseIntVar(env, name, { min, max, fallback }) {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') {
    if (fallback !== undefined) return fallback;
    fail(`${name} is required`);
  }
  const text = raw.trim();
  if (!/^(0|[1-9][0-9]*)$/.test(text)) fail(`${name} must be a decimal integer, got ${JSON.stringify(raw)}`);
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    fail(`${name} must be in [${min}, ${max}]`);
  }
  return value;
}

function parseFlag(env, name) {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return false;
  if (raw.trim() === '1') return true;
  if (raw.trim() === '0') return false;
  fail(`${name} must be 0 or 1`);
}

function parseUrl(raw, name) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    fail(`${name} contains an invalid URL`);
  }
  const loopback = ['127.0.0.1', 'localhost', '::1'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    fail(`${name} must be https (http only for loopback)`);
  }
  if (url.username || url.password) fail(`${name} must not embed credentials`);
  return url.toString();
}

/// Parse + validate the environment into a frozen config. Pure: no
/// file or network access, so every rejection is testable.
export function parseServiceConfig(env = process.env) {
  for (const name of Object.keys(env)) {
    if (name.startsWith('PQ_') && !KNOWN_VARS.has(name)) {
      fail(`unknown variable ${name} (typo?)`);
    }
  }
  const chainId = parseIntVar(env, 'PQ_CHAIN_ID', { min: 1, max: 2 ** 31 - 1 });
  const allowMainnet = parseFlag(env, 'PQ_ALLOW_MAINNET');
  if (chainId === 56 && !allowMainnet) {
    fail('PQ_CHAIN_ID=56 is BSC mainnet; set PQ_ALLOW_MAINNET=1 to confirm');
  }
  const permitAddress = required(env, 'PQ_PERMIT_ADDRESS');
  const launchpadAddress = required(env, 'PQ_LAUNCHPAD_ADDRESS');
  for (const [name, value] of [['PQ_PERMIT_ADDRESS', permitAddress], ['PQ_LAUNCHPAD_ADDRESS', launchpadAddress]]) {
    if (!ADDRESS.test(value) || BigInt(value) === 0n) fail(`${name} must be a non-zero 20-byte hex address`);
  }
  if (permitAddress.toLowerCase() === launchpadAddress.toLowerCase()) {
    fail('PQ_PERMIT_ADDRESS and PQ_LAUNCHPAD_ADDRESS must differ');
  }
  const authorityPkHash = required(env, 'PQ_AUTHORITY_PK_HASH');
  if (!HASH32.test(authorityPkHash)) fail('PQ_AUTHORITY_PK_HASH must be a 32-byte hex hash');
  const startBlock = parseIntVar(env, 'PQ_START_BLOCK', { min: 0, max: Number.MAX_SAFE_INTEGER });
  const rpcUrls = required(env, 'PQ_RPC_URLS').split(',').map((s) => s.trim()).filter(Boolean);
  if (rpcUrls.length === 0) fail('PQ_RPC_URLS must list at least one endpoint');
  if (new Set(rpcUrls).size !== rpcUrls.length) {
    // Duplicate endpoints fake provider agreement: the daemon would
    // cross-check a provider against itself.
    fail('PQ_RPC_URLS contains duplicates');
  }
  const confirmations = parseIntVar(env, 'PQ_CONFIRMATIONS', { min: 0, max: 10_000, fallback: 15 });
  const stalenessMs = parseIntVar(env, 'PQ_STALENESS_MS', { min: 1_000, max: 2 ** 31 - 1, fallback: 300_000 });
  const pollMs = parseIntVar(env, 'PQ_POLL_MS', { min: 1_000, max: 2 ** 31 - 1, fallback: 15_000 });
  if (stalenessMs <= confirmations * 3_000 + pollMs) {
    fail(
      `PQ_STALENESS_MS (${stalenessMs}) must exceed confirmations x 3s + poll ` +
      `(${confirmations * 3_000 + pollMs}) or the freshness gate never opens`,
    );
  }
  const alertWebhookUrl = env.PQ_ALERT_WEBHOOK_URL?.trim()
    ? parseUrl(env.PQ_ALERT_WEBHOOK_URL.trim(), 'PQ_ALERT_WEBHOOK_URL')
    : null;
  const snapshotPath = env.PQ_SNAPSHOT_PATH?.trim() || null;
  return Object.freeze({
    chainId,
    allowMainnet,
    allowTestSeed: parseFlag(env, 'PQ_ALLOW_TEST_SEED'),
    permitAddress,
    launchpadAddress,
    authorityPkHash: authorityPkHash.toLowerCase(),
    startBlock,
    rpcUrls: Object.freeze(rpcUrls.map((u) => parseUrl(u, 'PQ_RPC_URLS'))),
    seedFile: required(env, 'PQ_SEED_FILE'),
    logPath: required(env, 'PQ_LOG_PATH'),
    statePath: required(env, 'PQ_STATE_PATH'),
    host: env.PQ_HOST?.trim() || '127.0.0.1',
    port: parseIntVar(env, 'PQ_PORT', { min: 0, max: 65_535, fallback: 8787 }),
    confirmations,
    stalenessMs,
    pollMs,
    alertWebhookUrl,
    snapshotPath,
    snapshotMs: parseIntVar(env, 'PQ_SNAPSHOT_MS', { min: 1_000, max: 2 ** 31 - 1, fallback: 60_000 }),
  });
}

/// Read the 32-byte ML-DSA-65 seed (hex, optional 0x) from a
/// permission-locked regular file. Returns a Uint8Array the caller
/// must zero after keygen.
export function readSeedFile(path) {
  const stat = lstatSync(path);
  if (stat.isSymbolicLink()) fail('PQ_SEED_FILE must not be a symlink');
  if (!stat.isFile()) fail('PQ_SEED_FILE must be a regular file');
  if ((stat.mode & 0o077) !== 0) {
    fail(`PQ_SEED_FILE permissions ${(stat.mode & 0o777).toString(8)} grant group/other access; chmod 600`);
  }
  if (stat.size > 4096) fail('PQ_SEED_FILE is implausibly large for a 32-byte seed');
  const text = readFileSync(path, 'utf8').trim();
  const hex = text.startsWith('0x') || text.startsWith('0X') ? text.slice(2) : text;
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) fail('PQ_SEED_FILE must contain exactly 32 bytes of hex');
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

/// Compose reader + service + signer. `rpcsOverride` / `fetchImpl` /
/// `logger` are test seams; production uses config.rpcUrls.
/// Returns { config, daemon, service, listen, shutdown }.
export function createPermitServiceRuntime(config, { rpcsOverride = null, fetchImpl = fetch, logger = console } = {}) {
  const seed = readSeedFile(config.seedFile);
  let publicKey;
  let secretKey;
  try {
    if (seed.every((b) => b === 0)) fail('seed is all zeros');
    if (seed.every((b) => b === TEST_SEED_BYTE)) {
      if (config.chainId === 56) fail('the public test seed must never sign on mainnet');
      if (!config.allowTestSeed) fail('seed is the public Chapel test seed; set PQ_ALLOW_TEST_SEED=1 to confirm');
    }
    ({ publicKey, secretKey } = keygen(seed));
  } finally {
    seed.fill(0);
  }
  const authorityPk = mldsaHexToBytes(publicKeyToBlob65(publicKey));
  const derivedHash = bytesToHex(keccak256(authorityPk));
  if (derivedHash !== config.authorityPkHash) {
    fail(`seed derives authority pk hash ${derivedHash}, not PQ_AUTHORITY_PK_HASH ${config.authorityPkHash}`);
  }
  // Deterministic signing (FIPS 204 allows it; the Chapel fixtures
  // use it): no RNG dependency in the hot path.
  const sign = (digestBytes) => mldsaBytesToHex(mldsaSign(digestBytes, secretKey, { deterministic: true }));
  const probe = new Uint8Array(32);
  if (!mldsaVerify(mldsaHexToBytes(sign(probe)), probe, publicKey)) {
    fail('signer self-test failed');
  }

  const onAlert = async (alert) => {
    logger.error(`[pqlaunch] ALERT ${JSON.stringify(alert)}`);
    if (!config.alertWebhookUrl) return;
    const res = await fetchImpl(config.alertWebhookUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ source: 'pqlaunch-permit-service', chainId: config.chainId, alert }),
      signal: AbortSignal.timeout(10_000),
      redirect: 'error',
    });
    if (!res.ok) throw new Error(`alert webhook HTTP ${res.status}`);
  };

  let service = null;
  const daemon = createReaderDaemon({
    chainId: config.chainId,
    permitAddress: config.permitAddress,
    launchpadAddress: config.launchpadAddress,
    startBlock: config.startBlock,
    rpcs: rpcsOverride ?? config.rpcUrls.map((url) => createJsonRpcClient(url)),
    statePath: config.statePath,
    confirmations: config.confirmations,
    stalenessBoundMs: config.stalenessMs,
    getLogEntries: () => service.store.log.entries,
    onAlert,
    onError: (err) => logger.error(`[pqlaunch] reader poll failed: ${err.code ?? 'error'}: ${err.message}`),
  });
  service = createPermitService({
    chainId: config.chainId,
    permitAddress: config.permitAddress,
    sign,
    logPath: config.logPath,
    getConsumed: () => daemon.getConsumed(),
    getLaunched: () => daemon.getLaunched(),
    authorityPk,
    authorityPkHash: config.authorityPkHash,
  });

  let snapshotTimer = null;
  const publishSnapshot = () => {
    if (!config.snapshotPath) return;
    try {
      service.store.publishSnapshot(config.snapshotPath);
    } catch (err) {
      logger.error(`[pqlaunch] snapshot publish failed: ${err.message}`);
    }
  };

  async function listen() {
    daemon.start(config.pollMs);
    await new Promise((resolve, reject) => {
      service.server.once('error', reject);
      service.server.listen(config.port, config.host, resolve);
    });
    publishSnapshot();
    if (config.snapshotPath) {
      snapshotTimer = setInterval(publishSnapshot, config.snapshotMs);
      snapshotTimer.unref?.();
    }
    const address = service.server.address();
    logger.log(
      `[pqlaunch] permit service chain=${config.chainId} listening on ${config.host}:${address.port} ` +
      `providers=${config.rpcUrls.length} (issuance opens once the reader is fresh)`,
    );
    return address;
  }

  let shuttingDown = false;
  async function shutdown() {
    if (shuttingDown) return;
    shuttingDown = true;
    daemon.stop();
    if (snapshotTimer) clearInterval(snapshotTimer);
    await new Promise((resolve) => {
      const force = setTimeout(() => service.server.closeAllConnections?.(), 5_000);
      force.unref?.();
      service.server.close(() => {
        clearTimeout(force);
        resolve();
      });
    });
    publishSnapshot();
  }

  return Object.freeze({ config, daemon, service, listen, shutdown });
}

async function main() {
  const runtime = createPermitServiceRuntime(parseServiceConfig(process.env));
  const stop = (signal) => {
    console.log(`[pqlaunch] ${signal} received, shutting down`);
    runtime.shutdown().then(
      () => process.exit(0),
      (err) => {
        console.error(`[pqlaunch] shutdown failed: ${err.message}`);
        process.exit(1);
      },
    );
  };
  process.on('SIGTERM', () => stop('SIGTERM'));
  process.on('SIGINT', () => stop('SIGINT'));
  await runtime.listen();
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(`[pqlaunch] fatal: ${err.message}`);
    process.exit(1);
  });
}
