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

const TEST_SEED = new Uint8Array(32).fill(0x11); // public test seed
const fixture = JSON.parse(
  readFileSync(new URL('../test/fixtures/e2e_permit.json', import.meta.url), 'utf8'));

const { publicKey } = keygen(TEST_SEED);
if (publicKey.length !== 1952) throw new Error(`pk ${publicKey.length} != 1952`);
// Tie the FIPS key to the existing fixture: its expansion must hash to the
// pinned authorityPkHash, and the fixture signature must verify off-chain.
const blobHash = bytesToHex(keccak_256(hexToBytes(publicKeyToBlob65(publicKey))));
if (blobHash !== fixture.authorityPkHash) throw new Error('expanded pk hash != fixture');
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
  });
  const j = await res.json();
  if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
  return j.result;
}

async function probe(label, urls, expectChainId) {
  for (const url of urls) {
    try {
      const chainId = parseInt(await rpc(url, 'eth_chainId', []), 16);
      if (chainId !== expectChainId) {
        console.log(`${label} ${url}: chainId ${chainId} != ${expectChainId}, skip`);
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
      return { empty, good, bad };
    } catch (e) {
      console.log(`${label} ${url}: ${e.message}`);
    }
  }
  return null;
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

const one = '0x' + '0'.repeat(63) + '1';
const zero = '0x' + '0'.repeat(64);
if (chapel?.good === one && chapel?.bad === zero) {
  console.log('RESULT: Chapel 0x71 verifies our permit vector (1) and rejects tampered (0).');
} else {
  console.log('RESULT: Chapel probe did NOT confirm (see above).');
}
console.log(mainnet?.empty === zero || mainnet?.good === one
  ? 'RESULT: Mainnet 0x71 appears ACTIVE.'
  : 'RESULT: Mainnet 0x71 not active / not confirmed (empty return = pre-Hooke).');
