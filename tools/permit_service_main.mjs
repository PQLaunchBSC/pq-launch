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
//   PQ_RESERVED_NAMES_FILE (JSON [{name, symbol}] launched on a
//   previous stack; screened as duplicates after rotation, pass 51),
//   PQ_ALLOW_MAINNET, PQ_ALLOW_TEST_SEED,
//   PQ_ALLOW_PUBLIC_BIND                               (optional)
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
// - A configured snapshot must publish once at startup or the
//   process refuses to listen (pass 30); listen/shutdown are
//   promise-idempotent and serialized against each other.
//
// No TLS in-process and the default bind is loopback: terminate TLS
// and per-IP rate limits at the reverse proxy (pass 9).

import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  statSync,
} from 'node:fs';
import { resolve as resolvePath } from 'node:path';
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
import { hasDuplicateObjectKeys } from './json_strict.mjs';
import { createJsonRpcClient, createReaderDaemon } from './reader_daemon.mjs';
import { hasValidAddressChecksum } from './permit_request.mjs';

const KNOWN_VARS = new Set([
  'PQ_CHAIN_ID', 'PQ_PERMIT_ADDRESS', 'PQ_LAUNCHPAD_ADDRESS',
  'PQ_AUTHORITY_PK_HASH', 'PQ_START_BLOCK', 'PQ_RPC_URLS',
  'PQ_SEED_FILE', 'PQ_LOG_PATH', 'PQ_STATE_PATH',
  'PQ_HOST', 'PQ_PORT', 'PQ_CONFIRMATIONS', 'PQ_STALENESS_MS',
  'PQ_POLL_MS', 'PQ_ALERT_WEBHOOK_URL', 'PQ_SNAPSHOT_PATH',
  'PQ_SNAPSHOT_MS', 'PQ_RESERVED_NAMES_FILE',
  'PQ_ALLOW_MAINNET', 'PQ_ALLOW_TEST_SEED',
  'PQ_ALLOW_PUBLIC_BIND',
]);

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HASH32 = /^0x[0-9a-fA-F]{64}$/;
// Public fixture seed pinned on Chapel; anyone can sign with it.
const TEST_SEED_BYTE = 0x11;

function fail(message) {
  throw new TypeError(`permit service config: ${message}`);
}

/// Unknown runtime options are operator/test typos (pass 30, cf.
/// pass 29 factories): `rpcOverride` silently fell back to the
/// real RPC URLs, `loggerr` to the console.
function rejectUnknownOptions(options, allowed, factory) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError(`${factory} options must be an object`);
  }
  for (const key of Object.keys(options)) {
    if (!allowed.has(key)) throw new TypeError(`unknown ${factory} option: ${key}`);
  }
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
  // URL.hostname keeps the brackets on IPv6 literals ('[::1]'), so
  // the bare '::1' entry this list used to carry never matched and
  // a legitimate http://[::1] endpoint was refused (pass 25).
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    fail(`${name} must be https (http only for loopback)`);
  }
  if (url.username || url.password) fail(`${name} must not embed credentials`);
  // A fragment is never sent to the server; keeping it would let
  // two spellings of one endpoint pass the duplicate check below
  // as if they were independent providers (pass 25).
  url.hash = '';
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
  // Same allowlist as the deploy script (pass 13/25): Chapel (97),
  // local anvil (31337), BSC mainnet (56 + explicit confirm). Any
  // other chain is a typo that would otherwise happily sign permits
  // bound to a chain this deployment does not exist on — and with
  // PQ_ALLOW_TEST_SEED=1 the public seed would sign there too,
  // since the test-seed guard only excluded mainnet.
  if (![97, 31337, 56].includes(chainId)) {
    fail(`PQ_CHAIN_ID=${chainId} is not a supported chain (97 Chapel, 31337 anvil, 56 BSC mainnet)`);
  }
  if (chainId === 56 && !allowMainnet) {
    fail('PQ_CHAIN_ID=56 is BSC mainnet; set PQ_ALLOW_MAINNET=1 to confirm');
  }
  const permitAddress = required(env, 'PQ_PERMIT_ADDRESS');
  const launchpadAddress = required(env, 'PQ_LAUNCHPAD_ADDRESS');
  for (const [name, value] of [['PQ_PERMIT_ADDRESS', permitAddress], ['PQ_LAUNCHPAD_ADDRESS', launchpadAddress]]) {
    if (!ADDRESS.test(value) || BigInt(value) === 0n) fail(`${name} must be a non-zero 20-byte hex address`);
    // Pass 52: EIP-55 checksum — the launchpad address had no
    // downstream validation, so a typo'd checksummed address
    // silently pointed the reader at the wrong contract and the
    // launched index stayed empty.
    if (!hasValidAddressChecksum(value)) fail(`${name} has an invalid EIP-55 checksum (typo?)`);
  }
  if (permitAddress.toLowerCase() === launchpadAddress.toLowerCase()) {
    fail('PQ_PERMIT_ADDRESS and PQ_LAUNCHPAD_ADDRESS must differ');
  }
  const authorityPkHash = required(env, 'PQ_AUTHORITY_PK_HASH');
  if (!HASH32.test(authorityPkHash)) fail('PQ_AUTHORITY_PK_HASH must be a 32-byte hex hash');
  const startBlock = parseIntVar(env, 'PQ_START_BLOCK', { min: 0, max: Number.MAX_SAFE_INTEGER });
  const rpcRaw = required(env, 'PQ_RPC_URLS').split(',').map((s) => s.trim()).filter(Boolean);
  if (rpcRaw.length === 0) fail('PQ_RPC_URLS must list at least one endpoint');
  // Provider-count cap (pass 54): every poll cross-checks every
  // provider (chain id, head, logs, metadata, block hashes), so
  // an unbounded list multiplies per-poll RPC work and the
  // slowest-provider gate; 8 independent endpoints is already
  // far past a sane agreement set, and a longer list is a
  // config paste error, not redundancy.
  if (rpcRaw.length > 8) fail('PQ_RPC_URLS must list at most 8 endpoints');
  // Dedupe AFTER URL normalization (pass 25): the raw-string check
  // accepted 'https://a.example.com' + 'https://A.example.com:443/'
  // (and fragment-only variants), which normalize to one endpoint —
  // the daemon then cross-checked a provider against itself while
  // believing it had independent agreement. Pass 48: URL
  // normalization alone still treats 'rpc.example.com.' (trailing
  // root dot, same DNS name) and the loopback aliases
  // localhost / 127.0.0.1 / [::1] as distinct providers, so the
  // dedupe key canonicalizes those too. The configured URL itself
  // is kept as written for fetching; only the comparison key is
  // canonicalized. Percent-encoded path spellings stay distinct:
  // whether '/%61pi' equals '/api' is the server's call.
  const rpcUrls = rpcRaw.map((u) => parseUrl(u, 'PQ_RPC_URLS'));
  const rpcDedupeKey = (text) => {
    const url = new URL(text);
    let host = url.hostname.replace(/\.$/, '');
    if (host === 'localhost' || host === '127.0.0.1' || host === '[::1]') host = 'loopback';
    // Trailing slashes (pass 53): '/api' and '/api/' are the same
    // endpoint for every RPC server this targets, and counting
    // them as independent providers defeats the cross-check.
    const pathname = url.pathname.replace(/\/+$/, '') || '/';
    return `${url.protocol}//${host}${url.port ? `:${url.port}` : ''}${pathname}${url.search}`;
  };
  if (new Set(rpcUrls.map(rpcDedupeKey)).size !== rpcUrls.length) {
    fail('PQ_RPC_URLS contains duplicates');
  }
  // min 1 (pass 25): 0 confirmations reads the unfinalized head as
  // final, so a reorg could un-consume a nonce / un-launch a token
  // the screening already relied on. The exact depth stays an
  // operator/CC choice; zero is not a depth.
  // Caps tightened (pass 51): the old maxima (10000 confirmations,
  // ~24.8-day staleness/poll) were timer-overflow bounds, not sane
  // operating points, and each silently breaks a safety invariant
  // the rest of the system assumes. Confirmations cap at 100
  // (~5 min at BSC's 3s blocks, already deep finality): beyond
  // that the finalized head lags so far behind expiry that a
  // launch can finalize after its permit's name reservation
  // (expiry + NAME_RESERVATION_GRACE_SECONDS = 3600s in
  // permit_api.mjs) has lapsed. Staleness caps at 30 min, which
  // must stay under that 3600s grace: issuance already refuses
  // when the reader is stale, so a staleness bound past the grace
  // would let the API issue against an index missing a launch
  // whose reservation expired — the duplicate-name window the
  // grace exists to close. Poll caps at 5 min: a longer interval
  // starves the freshness gate the same way (and the bound below
  // would force staleness up with it).
  const confirmations = parseIntVar(env, 'PQ_CONFIRMATIONS', { min: 1, max: 100, fallback: 15 });
  const stalenessMs = parseIntVar(env, 'PQ_STALENESS_MS', { min: 1_000, max: 1_800_000, fallback: 300_000 });
  const pollMs = parseIntVar(env, 'PQ_POLL_MS', { min: 1_000, max: 300_000, fallback: 15_000 });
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
  // Previous-stack launched pairs to keep screening as duplicates
  // after rotation (pass 51); read + shape-checked at runtime
  // startup (readReservedNamesFile), path collision-checked below
  // like every other file role — a reserved-names path aliasing
  // the log/state/seed would be read as JSON at startup and, if
  // it aliased a writable store, corrupted by it.
  const reservedNamesFile = env.PQ_RESERVED_NAMES_FILE?.trim() || null;
  const seedFile = required(env, 'PQ_SEED_FILE');
  const logPath = required(env, 'PQ_LOG_PATH');
  const statePath = required(env, 'PQ_STATE_PATH');
  // File-role collisions (pass 25): every path was accepted
  // independently, so PQ_LOG_PATH == PQ_STATE_PATH corrupted both
  // stores, and PQ_SNAPSHOT_PATH == PQ_SEED_FILE made the first
  // snapshot publish rename over (destroy) the authority seed;
  // log == seed appended JSONL to the seed file. Compare resolved
  // paths, including the predictable '.tmp' siblings the state
  // persist and snapshot publish write through. Symlink/hardlink
  // aliases of existing files are caught by inode at runtime.
  const fileRoles = [
    ['PQ_SEED_FILE', seedFile],
    ['PQ_LOG_PATH', logPath],
    ['PQ_STATE_PATH', statePath],
    ['PQ_STATE_PATH tmp', `${statePath}.tmp`],
    ...(snapshotPath
      ? [['PQ_SNAPSHOT_PATH', snapshotPath], ['PQ_SNAPSHOT_PATH tmp', `${snapshotPath}.tmp`]]
      : []),
    ...(reservedNamesFile ? [['PQ_RESERVED_NAMES_FILE', reservedNamesFile]] : []),
  ];
  const seenPaths = new Map();
  for (const [name, path] of fileRoles) {
    const resolved = resolvePath(path);
    if (seenPaths.has(resolved)) {
      fail(`${name} and ${seenPaths.get(resolved)} resolve to the same file (${resolved})`);
    }
    seenPaths.set(resolved, name);
  }
  // Bind host (pass 25): the design terminates TLS + per-IP rate
  // limits at a reverse proxy in front of a loopback bind, but any
  // PQ_HOST was accepted, so PQ_HOST=0.0.0.0 silently exposed the
  // plaintext, un-rate-limited API to the network. Non-loopback
  // now needs the same explicit confirm as mainnet/test-seed.
  // Normalize loopback spellings Node cannot bind as written
  // (pass 30): '[::1]' passed the loopback check below but
  // server.listen('[::1]') dies ENOTFOUND, and 'LOCALHOST' is
  // loopback yet demanded the public-bind confirm.
  let host = env.PQ_HOST?.trim() || '127.0.0.1';
  if (host === '[::1]') host = '::1';
  if (host.toLowerCase() === 'localhost') host = 'localhost';
  const allowPublicBind = parseFlag(env, 'PQ_ALLOW_PUBLIC_BIND');
  const loopbackHost =
    host === 'localhost' || host === '::1' || host === '[::1]' ||
    /^127\.(25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.(25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.(25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})$/.test(host);
  if (!loopbackHost && !allowPublicBind) {
    fail(`PQ_HOST=${host} is not loopback; set PQ_ALLOW_PUBLIC_BIND=1 to confirm direct exposure`);
  }
  return Object.freeze({
    chainId,
    allowMainnet,
    allowTestSeed: parseFlag(env, 'PQ_ALLOW_TEST_SEED'),
    allowPublicBind,
    permitAddress,
    launchpadAddress,
    authorityPkHash: authorityPkHash.toLowerCase(),
    startBlock,
    rpcUrls: Object.freeze(rpcUrls),
    seedFile,
    logPath,
    statePath,
    host,
    port: parseIntVar(env, 'PQ_PORT', { min: 0, max: 65_535, fallback: 8787 }),
    confirmations,
    stalenessMs,
    pollMs,
    alertWebhookUrl,
    snapshotPath,
    reservedNamesFile,
    snapshotMs: parseIntVar(env, 'PQ_SNAPSHOT_MS', { min: 1_000, max: 2 ** 31 - 1, fallback: 60_000 }),
  });
}

/// Read the 32-byte ML-DSA-65 seed (hex, optional 0x) from a
/// permission-locked regular file. Returns a Uint8Array the caller
/// must zero after keygen.
export function readSeedFile(path) {
  const lst = lstatSync(path);
  if (lst.isSymbolicLink()) fail('PQ_SEED_FILE must not be a symlink');
  // Open with O_NOFOLLOW and fstat the descriptor (pass 25): the
  // lstat-then-readFileSync sequence checked one file and read
  // whatever the path pointed at a moment later, so a symlink
  // swapped in between was followed despite the guard above.
  let fd;
  try {
    // O_NONBLOCK (pass 53): opening a FIFO O_RDONLY blocks until a
    // writer appears, so a FIFO seed path hung startup forever
    // before fstat could refuse it. Harmless on regular files.
    fd = openSync(
      path,
      fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0),
    );
  } catch (err) {
    if (err.code === 'ELOOP') fail('PQ_SEED_FILE must not be a symlink');
    throw err;
  }
  let text;
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) fail('PQ_SEED_FILE must be a regular file');
    if ((stat.mode & 0o077) !== 0) {
      fail(`PQ_SEED_FILE permissions ${(stat.mode & 0o777).toString(8)} grant group/other access; chmod 600`);
    }
    if (stat.size > 4096) fail('PQ_SEED_FILE is implausibly large for a 32-byte seed');
    // Bounded fd read (pass 53): readFileSync(fd) reads to EOF, so
    // a file grown after fstat read unboundedly.
    const buf = Buffer.alloc(4097);
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n === 0) break;
      total += n;
      if (total > 4096) fail('PQ_SEED_FILE is implausibly large for a 32-byte seed');
    }
    text = buf.toString('utf8', 0, total).trim();
  } finally {
    closeSync(fd);
  }
  const hex = text.startsWith('0x') || text.startsWith('0X') ? text.slice(2) : text;
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) fail('PQ_SEED_FILE must contain exactly 32 bytes of hex');
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

/// Read the previous-stack reserved name pairs (pass 51): a JSON
/// array of {name, symbol} string pairs exported from the old
/// stack's launched index at rotation (docs/ROTATION_RUNBOOK.md).
/// Shape-checked fail-closed at startup, like every other config
/// input: a malformed file must refuse startup, never silently
/// screen with some pairs dropped (that reopens exactly the
/// copycat window the file exists to close). Length caps mirror
/// the launched index; skeleton checks happen in createPermitApi,
/// which also refuses startup on a skeleton-empty pair. Error
/// messages never echo file content.
export function readReservedNamesFile(path) {
  // Open-then-fstat with O_NONBLOCK (pass 53, cf. readSeedFile):
  // stat-then-read-by-path could swap in a FIFO between the two
  // and hang startup, and the size cap was checked on the stat
  // while the read itself was unbounded.
  let fd;
  try {
    fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0));
  } catch {
    fail('PQ_RESERVED_NAMES_FILE cannot be read (missing or inaccessible)');
  }
  let parsed;
  let text;
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) fail('PQ_RESERVED_NAMES_FILE must be a regular file');
    // A launched-pair list is small; an implausibly large file is
    // a wrong path, and reading it whole at startup is unbounded.
    if (stat.size > 16 * 1024 * 1024) {
      fail('PQ_RESERVED_NAMES_FILE is implausibly large for a name-pair list');
    }
    const buf = Buffer.alloc(16 * 1024 * 1024 + 1);
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n === 0) break;
      total += n;
      if (total > 16 * 1024 * 1024) {
        fail('PQ_RESERVED_NAMES_FILE is implausibly large for a name-pair list');
      }
    }
    text = buf.toString('utf8', 0, total);
    parsed = JSON.parse(text);
  } catch (err) {
    if (err instanceof Error && err.message.includes('PQ_RESERVED_NAMES_FILE')) throw err;
    fail('PQ_RESERVED_NAMES_FILE must contain a JSON array of {name, symbol} pairs');
  } finally {
    closeSync(fd);
  }
  // Duplicate keys (pass 53): JSON.parse keeps the last, so
  // {"name":"Real","name":"Fake",...} screened the wrong pair
  // while the file reads as reserving the real one.
  if (hasDuplicateObjectKeys(text)) {
    fail('PQ_RESERVED_NAMES_FILE must not contain duplicate object keys');
  }
  if (!Array.isArray(parsed)) {
    fail('PQ_RESERVED_NAMES_FILE must contain a JSON array of {name, symbol} pairs');
  }
  for (let i = 0; i < parsed.length; i++) {
    const entry = parsed[i];
    if (
      entry === null || typeof entry !== 'object' || Array.isArray(entry) ||
      Object.keys(entry).some((k) => k !== 'name' && k !== 'symbol') ||
      typeof entry.name !== 'string' || entry.name === '' || entry.name.length > 512 ||
      typeof entry.symbol !== 'string' || entry.symbol === '' || entry.symbol.length > 128
    ) {
      fail(
        `PQ_RESERVED_NAMES_FILE entry ${i} must be a {name, symbol} pair of ` +
        'non-empty strings within the launched-index caps',
      );
    }
  }
  return Object.freeze(
    parsed.map((e) => Object.freeze({ name: e.name, symbol: e.symbol })),
  );
}

/// Compose reader + service + signer. `rpcsOverride` / `fetchImpl` /
/// `logger` are test seams; production uses config.rpcUrls.
/// Returns { config, daemon, service, listen, shutdown }.
export function createPermitServiceRuntime(config, options = {}) {
  rejectUnknownOptions(
    options,
    new Set(['rpcsOverride', 'fetchImpl', 'logger']),
    'createPermitServiceRuntime',
  );
  const { rpcsOverride = null, fetchImpl = fetch, logger = console } = options;
  if (config === null || typeof config !== 'object' || Array.isArray(config)) {
    fail('config must be the object parseServiceConfig returns');
  }
  // Mainnet guard re-checked here (pass 53), like the test-seed
  // refusal below: parseServiceConfig enforces it for the env
  // path, but a hand-built config object (embedder, future
  // wrapper) reached a live mainnet signer with no
  // PQ_ALLOW_MAINNET confirmation at all.
  if (![97, 31337, 56].includes(config.chainId)) {
    fail(`chainId=${config.chainId} is not a supported chain (97 Chapel, 31337 anvil, 56 BSC mainnet)`);
  }
  if (config.chainId === 56 && !config.allowMainnet) {
    fail('chainId=56 is BSC mainnet; set PQ_ALLOW_MAINNET=1 to confirm');
  }
  // Consumed-field validation (pass 53): a hand-built config
  // missing host/port bound the plaintext API on all interfaces
  // (listen(undefined, undefined)), a missing snapshotMs armed a
  // ~1ms snapshot-rewrite timer, and a missing rpcUrls threw
  // only after binding. Validate the fields the runtime actually
  // consumes, with the same ranges parseServiceConfig enforces.
  const intIn = (value, min, max) =>
    Number.isSafeInteger(value) && value >= min && value <= max;
  if (typeof config.host !== 'string' || config.host === '') {
    fail('config.host must be a non-empty string');
  }
  const loopbackHost =
    config.host === 'localhost' || config.host === '::1' || config.host === '[::1]' ||
    /^127\.(25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.(25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.(25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})$/.test(config.host);
  if (!loopbackHost && !config.allowPublicBind) {
    fail(`config.host=${config.host} is not loopback; set PQ_ALLOW_PUBLIC_BIND=1 to confirm direct exposure`);
  }
  if (!intIn(config.port, 0, 65_535)) fail('config.port must be an integer in [0, 65535]');
  if (!intIn(config.pollMs, 1_000, 300_000)) fail('config.pollMs must be an integer in [1000, 300000]');
  if (!intIn(config.snapshotMs, 1_000, 2 ** 31 - 1)) {
    fail('config.snapshotMs must be an integer in [1000, 2^31-1]');
  }
  if (!intIn(config.confirmations, 1, 100)) fail('config.confirmations must be an integer in [1, 100]');
  if (!intIn(config.stalenessMs, 1_000, 1_800_000)) {
    fail('config.stalenessMs must be an integer in [1000, 1800000]');
  }
  if (rpcsOverride === null &&
      (!Array.isArray(config.rpcUrls) || config.rpcUrls.length === 0 ||
       config.rpcUrls.some((u) => typeof u !== 'string' || u === ''))) {
    fail('config.rpcUrls must be a non-empty array of URL strings');
  }
  if (typeof fetchImpl !== 'function') throw new TypeError('fetchImpl must be a function');
  if (!logger || typeof logger.log !== 'function' || typeof logger.error !== 'function') {
    throw new TypeError('logger must provide log() and error()');
  }
  if (
    rpcsOverride !== null &&
    (!Array.isArray(rpcsOverride) || rpcsOverride.length === 0 ||
      rpcsOverride.some((r) => typeof r !== 'function'))
  ) {
    throw new TypeError('rpcsOverride must be null or a non-empty array of functions');
  }
  // Inode-level file-role check (pass 25): resolved-path comparison
  // in parseServiceConfig cannot see symlink/hardlink aliases, and
  // the log append follows symlinks — a PQ_LOG_PATH symlinked to
  // the seed file would append JSONL to it. Existing files only;
  // a not-yet-created log/state/snapshot cannot alias the seed
  // without its path resolving onto it, which config already
  // refuses. Runs before anything opens the log for append.
  const inodeRoles = [
    ['PQ_SEED_FILE', config.seedFile],
    ['PQ_LOG_PATH', config.logPath],
    ['PQ_STATE_PATH', config.statePath],
    ...(config.snapshotPath ? [['PQ_SNAPSHOT_PATH', config.snapshotPath]] : []),
    // Pass 51: a reserved-names symlink onto the seed/log/state
    // is the same aliasing hazard as the other roles.
    ...(config.reservedNamesFile
      ? [['PQ_RESERVED_NAMES_FILE', config.reservedNamesFile]]
      : []),
  ];
  const seenInodes = new Map();
  for (const [name, path] of inodeRoles) {
    let stat;
    try {
      stat = statSync(path);
    } catch {
      continue; // does not exist yet
    }
    const key = `${stat.dev}:${stat.ino}`;
    if (seenInodes.has(key)) {
      fail(`${name} and ${seenInodes.get(key)} are the same file (symlink/hardlink alias)`);
    }
    seenInodes.set(key, name);
  }
  // Previous-stack pairs (pass 51), read before anything listens
  // or polls: a malformed reserved-names file refuses startup
  // here, not on the first POST. Hand-built configs without the
  // field (embedders) simply screen no extras.
  const extraLaunched = config.reservedNamesFile
    ? readReservedNamesFile(config.reservedNamesFile)
    : [];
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
    // Release the connection either way (pass 25): an unread body
    // holds its socket until GC, and a chatty webhook endpoint
    // answering every alert with a large body could pin sockets
    // across retries.
    await res.body?.cancel().catch(() => {});
    if (!res.ok) throw new Error(`alert webhook HTTP ${res.status}`);
  };

  let service = null;
  // Memoized by length+tip (pass 30): `log.entries` copies the
  // whole issuance log, and the daemon asked for it every poll
  // even when nothing had been issued since the last one. The tip
  // hash chains every earlier entry, so length+tip identify the
  // history; the daemon's own reconciliation cache keys on the
  // same pair.
  let cachedLogEntries = null;
  let cachedLogLength = -1;
  let cachedLogTip = null;
  const getLogEntries = () => {
    const log = service.store.log;
    const length = log.length;
    const tip = length ? log.entryAt(length - 1).entryHash : null;
    if (cachedLogEntries && length === cachedLogLength && tip === cachedLogTip) {
      return cachedLogEntries;
    }
    cachedLogEntries = log.entries;
    cachedLogLength = length;
    cachedLogTip = tip;
    return cachedLogEntries;
  };
  const daemon = createReaderDaemon({
    chainId: config.chainId,
    permitAddress: config.permitAddress,
    launchpadAddress: config.launchpadAddress,
    // Reader cross-checks this against permit.authorityPkHash()
    // on chain every poll, alongside the address wiring.
    authorityPkHash: config.authorityPkHash,
    startBlock: config.startBlock,
    rpcs: rpcsOverride ?? config.rpcUrls.map((url) => createJsonRpcClient(url)),
    statePath: config.statePath,
    confirmations: config.confirmations,
    stalenessBoundMs: config.stalenessMs,
    getLogEntries,
    onAlert,
    // Flatten to one log line (pass 48): daemon errors can carry
    // provider-controlled text; the RPC client already flattens
    // its own, this keeps the sink safe for every error source.
    onError: (err) => logger.error(
      `[pqlaunch] reader poll failed: ${err.code ?? 'error'}: ` +
      String(err.message).replace(/[\u0000-\u001f\u007f]/g, ' '),
    ),
  });
  service = createPermitService({
    chainId: config.chainId,
    permitAddress: config.permitAddress,
    sign,
    logPath: config.logPath,
    getConsumed: () => daemon.getConsumed(),
    getLaunched: () => daemon.getLaunched(),
    // Previous-stack launched pairs stay duplicate-screened after
    // rotation (pass 51); empty when PQ_RESERVED_NAMES_FILE unset.
    screening: { extraLaunched },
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

  let listening = false;
  let listenPromise = null;
  let shutdownPromise = null;
  // Idempotent by promise, like shutdown (pass 30): concurrent
  // listen() calls each bound, logged, published, and armed a
  // snapshot timer — shutdown cleared only the last timer, so a
  // leaked timer kept publishing snapshots after shutdown. A
  // failed listen clears the cached promise so an embedder can
  // retry after fixing the cause (pass 25).
  function listen() {
    if (shutdownPromise) fail('runtime already shut down');
    if (listenPromise) return listenPromise;
    listenPromise = (async () => {
      // A configured snapshot that cannot publish refuses startup
      // (pass 30), before anything polls or listens: a snapshot
      // path in a missing directory previously logged an error
      // per publish while the service ran on without its public
      // anchor — the same health-ok/never-works wiring passes 26
      // and 28 removed for the log and state paths. Periodic and
      // final publishes stay log-only: a transient failure later
      // must not kill a running service.
      if (config.snapshotPath) {
        service.store.publishSnapshot(config.snapshotPath);
      }
      daemon.start(config.pollMs);
      try {
        await new Promise((resolve, reject) => {
          // Remove the bind-error listener on success (pass 48):
          // left in place it silently swallowed the first
          // post-listen server error (e.g. an accept failure)
          // and the second then crashed the process unlogged.
          const onBindError = (err) => reject(err);
          service.server.once('error', onBindError);
          service.server.listen(config.port, config.host, () => {
            service.server.removeListener('error', onBindError);
            resolve();
          });
        });
      } catch (err) {
        // Do not leave the reader polling (and alerting) behind a
        // failed bind (pass 25): in production main() exits, but an
        // embedder retrying listen() would stack poll loops on a
        // runtime that never served.
        daemon.stop();
        throw err;
      }
      listening = true;
      // Post-listen server errors (accept failures) are logged,
      // not fatal and not silent (pass 48). Attached once: a
      // successful listen happens at most once per runtime
      // (memoized promise; shutdown refuses a second listen).
      service.server.on('error', (err) => {
        logger.error(`[pqlaunch] http server error: ${err.code ?? 'error'}: ${err.message}`);
      });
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
    })();
    const attempt = listenPromise;
    attempt.catch(() => {
      if (listenPromise === attempt) listenPromise = null;
    });
    return listenPromise;
  }

  // Idempotent by promise, not by flag (pass 25): the old boolean
  // made a second shutdown() resolve immediately while the first
  // was still closing — in main() a SIGINT arriving during a
  // SIGTERM shutdown then called process.exit(0) before the final
  // snapshot publish and connection drain had run.
  function shutdown() {
    if (shutdownPromise) return shutdownPromise;
    shutdownPromise = (async () => {
      // Serialize after an in-flight listen (pass 30): closing
      // the server mid-bind left the listen promise unsettled
      // forever and the snapshot timer armed after shutdown.
      // Waiting for the bind, then closing, settles both.
      if (listenPromise) await listenPromise.catch(() => {});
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
      listening = false;
      publishSnapshot();
    })();
    return shutdownPromise;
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
