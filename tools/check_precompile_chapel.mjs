#!/usr/bin/env node
// Read-only probe of the BEP-736 ML-DSA-65 precompile (0x71) on BSC Chapel
// testnet (and, for activation status only, BSC mainnet).
//
// Uses the SAME public test vector as test/fixtures/e2e_permit.json: the
// FIPS 204 public key (1,952 B) regenerated from the public fixed seed,
// the 32-byte permit digest, and its 3,309-byte signature. Per BEP-736 /
// Phase 0 integration guide the precompile input is exactly
//   publicKey || message(32 B) || signature
// verified in FIPS 204 pure mode with empty context -- the same form our
// LaunchPermit digest is already signed in. Returns a 32-byte word: 1 =
// valid, 0 = invalid. Before Hooke, 0x71 is an empty account and eth_call
// returns empty data (0x).
//
// eth_call only: no deployment, no spending, no keys beyond the public
// test seed. Run from repo root: node tools/check_precompile_chapel.mjs
import { readFileSync } from 'node:fs';
import { keccak_256 } from '../vendor-verity/js/node_modules/@noble/hashes/sha3.js';
import {
  keygen, publicKeyToBlob65, hexToBytes, bytesToHex, verify,
} from '../vendor-verity/js/mldsa65.js';
import { classifyPrecompileProbe } from './operator_input.mjs';

const TEST_SEED = new Uint8Array(32).fill(0x11); // public test seed
const fixture = JSON.parse(
  readFileSync(new URL('../test/fixtures/e2e_permit.json', import.meta.url), 'utf8'));

const { publicKey } = keygen(TEST_SEED);
if (publicKey.length !== 1952) throw new Error(`pk ${publicKey.length} != 1952`);
// Tie the FIPS key to the existing fixture: its expansion must hash to the
// pinned authorityPkHash, and the fixture signature must verify off-chain.
// Pass 37: validate fixture field shapes before trusting them — a
// truncated digest would build a wrong-length precompile input and
// read as "precompile inactive" instead of "fixture broken".
// Pass 44: shape-check runs BEFORE the hash comparison and hashes are
// case-normalized, so an uppercase-but-valid fixture hash no longer
// reads as signer drift.
for (const [field, bytes] of [['digest', 32], ['signature', 3309],
                              ['authorityPkHash', 32], ['authorityFipsPkHash', 32]]) {
  if (typeof fixture[field] !== 'string' ||
      !new RegExp(`^0x[0-9a-fA-F]{${bytes * 2}}$`).test(fixture[field])) {
    throw new Error(`fixture.${field} is not ${bytes} bytes of hex`);
  }
}
const blobHash = bytesToHex(keccak_256(hexToBytes(publicKeyToBlob65(publicKey))));
if (blobHash !== fixture.authorityPkHash.toLowerCase()) {
  throw new Error('expanded pk hash != fixture');
}
if (bytesToHex(keccak_256(publicKey)) !== fixture.authorityFipsPkHash.toLowerCase()) {
  throw new Error('fips pk hash != fixture authorityFipsPkHash');
}
const digest = hexToBytes(fixture.digest);
const signature = hexToBytes(fixture.signature);
if (signature.length !== 3309) throw new Error(`sig ${signature.length} != 3309`);
if (!verify(signature, digest, publicKey)) throw new Error('off-chain verify failed');

const concat = (...ps) => Uint8Array.from(ps.flatMap((p) => [...p]));
const goodInput = concat(publicKey, digest, signature); // 5,293 B
const badDigest = Uint8Array.from(digest); badDigest[0] ^= 1;
const badInput = concat(publicKey, badDigest, signature);

async function rpc(url, method, params) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(8_000),
    // Pass 53: a compromised endpoint must not 307 the POST to an
    // internal service.
    redirect: 'error',
  });
  if (!res.ok) throw new Error(`${method}: HTTP ${res.status}`);
  // Pass 44/53: cap the body WHILE streaming (res.text() buffered
  // unboundedly before the length check ran) and require the
  // response to answer OUR request id — a mismatched id is not
  // our result.
  const chunks = [];
  let total = 0;
  for await (const chunk of res.body) {
    total += chunk.length;
    if (total > 65_536) throw new Error(`${method}: response too large`);
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  let j;
  try { j = JSON.parse(text); } catch {
    throw new Error(`${method}: response is not JSON`);
  }
  if (j !== null && typeof j === 'object' && !Array.isArray(j) && j.id !== 1) {
    throw new Error(`${method}: JSON-RPC id mismatch`);
  }
  if (j === null || typeof j !== 'object' || Array.isArray(j)) {
    throw new Error(`${method}: malformed JSON-RPC response`);
  }
  if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
  if (typeof j.result !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(j.result)) {
    throw new Error(`${method}: result is not even-length hex`);
  }
  return j.result;
}

async function probe(label, urls, expectChainId) {
  // Pass 37: query EVERY endpoint and classify the set. Returning the
  // first endpoint that answered let one stale/lying RPC decide the
  // activation verdict; conflicting answers now read as conflicting.
  const results = [];
  for (const url of urls) {
    try {
      const chainId = parseInt(await rpc(url, 'eth_chainId', []), 16);
      if (chainId !== expectChainId) {
        console.log(`${label} ${url}: chainId ${chainId} != ${expectChainId}, skip`);
        results.push(null);
        continue;
      }
      const block = parseInt(await rpc(url, 'eth_blockNumber', []), 16);
      const call = (data) => rpc(url, 'eth_call',
        [{ to: '0x0000000000000000000000000000000000000071', data }, 'latest']);
      const empty = await call('0x');
      const good = await call(bytesToHex(goodInput));
      const bad = await call(bytesToHex(badInput));
      let estimate = 'n/a';
      try {
        estimate = parseInt(await rpc(url, 'eth_estimateGas',
          [{ to: '0x0000000000000000000000000000000000000071', data: bytesToHex(goodInput) }]), 16);
      } catch (e) { estimate = `error: ${e.message}`; }
      console.log(`${label} ${url}`);
      console.log(`  chainId=${chainId} block=${block}`);
      console.log(`  empty input -> ${empty}`);
      console.log(`  valid permit vector -> ${good}`);
      console.log(`  tampered digest     -> ${bad}`);
      console.log(`  eth_estimateGas(valid) = ${estimate}`);
      results.push({ empty, good, bad });
    } catch (e) {
      console.log(`${label} ${url}: ${e.message}`);
      results.push(null);
    }
  }
  return classifyPrecompileProbe(results);
}

console.log(`input bytes=${goodInput.length} digest=${fixture.digest}`);
const chapel = await probe('Chapel', [
  'https://bsc-testnet-rpc.publicnode.com',
  'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
  'https://data-seed-prebsc-2-s1.bnbchain.org:8545',
], 97);
const mainnet = await probe('Mainnet', [
  'https://bsc-rpc.publicnode.com',
  'https://bsc-dataseed.bnbchain.org',
], 56);

// Pass 37: "active" requires the valid vector to verify (1) and the
// tampered one to reject (0) on every answering endpoint. The old
// mainnet check also declared ACTIVE when empty input returned 0,
// which only proves something responds at 0x71.
console.log(chapel === 'confirmed'
  ? 'RESULT: Chapel 0x71 verifies our permit vector (1) and rejects tampered (0).'
  : `RESULT: Chapel probe did NOT confirm (${chapel}; see above).`);
console.log(mainnet === 'confirmed'
  ? 'RESULT: Mainnet 0x71 verifies our permit vector: ACTIVE.'
  : mainnet === 'inactive'
    ? 'RESULT: Mainnet 0x71 not active (empty return = pre-Hooke).'
    : `RESULT: Mainnet 0x71 status ${mainnet}: do not treat as active.`);
