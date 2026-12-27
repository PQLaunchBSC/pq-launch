#!/usr/bin/env node
// Generates test/fixtures/e2e_permit.json: a real ML-DSA-65 signature over a
// LaunchPermit digest, for test/LaunchPermitE2E.t.sol.
//
// TEST KEY ONLY. The seed below is public and fixed so the fixture is
// reproducible; it must never be used as a real launch authority key.
//
// The permit digest binds chainId and the LaunchPermit contract address, so
// both are fixed here: chainId 97 (BSC testnet) and PERMIT_ADDRESS, which the
// Foundry test etches the deployed LaunchPermit runtime onto.
//
// Run from the repo root (after `npm ci` in vendor-verity/js):
//   node tools/gen_e2e_vector.mjs
import { writeFileSync } from 'node:fs';
import { keccak_256 } from '../vendor-verity/js/node_modules/@noble/hashes/sha3.js';
import {
  keygen, sign, verify, publicKeyToBlob65, hexToBytes, bytesToHex,
} from '../vendor-verity/js/mldsa65.js';

const CHAIN_ID = 97n;
const PERMIT_ADDRESS = '0x00000000000000000000000000000000beef0001';
const LAUNCHER = '0x00000000000000000000000000000000000a11ce';
const NONCE = 1n;
const EXPIRY = 1_900_000_000n;
const PARAMS = {
  name: 'Quantum Cat',
  symbol: 'QCAT',
  totalSupply: 1_000_000_000n * 10n ** 18n,
  creator: LAUNCHER,
  metadata: 'ipfs://example',
};
const TEST_SEED = new Uint8Array(32).fill(0x11); // public test seed, see header

const utf8 = (s) => new TextEncoder().encode(s);
const keccak = (bytes) => keccak_256(bytes);
// abi.encode of static types: every value is one 32-byte word.
const wordUint = (n) => hexToBytes('0x' + n.toString(16).padStart(64, '0'));
const wordAddr = (a) => wordUint(BigInt(a));
const concat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));

// Mirror LaunchPermit.hashLaunchParams / permitDigest exactly.
const domain = keccak(utf8('PQ-BSC LaunchPermit v1'));
const metadataHash = keccak(utf8(PARAMS.metadata));
const launchParamsHash = keccak(concat(
  keccak(utf8(PARAMS.name)),
  keccak(utf8(PARAMS.symbol)),
  wordUint(PARAMS.totalSupply),
  wordAddr(PARAMS.creator),
  metadataHash,
));
const digest = keccak(concat(
  domain,
  wordUint(CHAIN_ID),
  wordAddr(PERMIT_ADDRESS),
  wordAddr(LAUNCHER),
  launchParamsHash,
  wordUint(NONCE),
  wordUint(EXPIRY),
));

const { publicKey, secretKey } = keygen(TEST_SEED);
const blobHex = publicKeyToBlob65(publicKey); // 38,112-byte expanded key
const signature = sign(digest, secretKey, { deterministic: true });
if (!verify(signature, digest, publicKey)) throw new Error('off-chain verify failed');

const fixture = {
  warning: 'TEST VECTOR ONLY - public fixed seed, never a real authority key',
  chainId: Number(CHAIN_ID),
  permitAddress: PERMIT_ADDRESS,
  launcher: LAUNCHER,
  nonce: Number(NONCE),
  expiry: Number(EXPIRY),
  name: PARAMS.name,
  symbol: PARAMS.symbol,
  totalSupply: PARAMS.totalSupply.toString(),
  creator: PARAMS.creator,
  metadataHash: bytesToHex(metadataHash),
  launchParamsHash: bytesToHex(launchParamsHash),
  digest: bytesToHex(digest),
  authorityPkHash: bytesToHex(keccak(hexToBytes(blobHex))),
  // FIPS 204 public key (1,952 B): the form the BEP-736 precompile at 0x71
  // takes. Same key as `blob`, unexpanded. Verified live on Chapel
  // 2026-12-27 via tools/check_precompile_chapel.mjs (returns 1; tampered
  // digest returns 0; mainnet 0x71 still returns empty = pre-Hooke).
  fipsPublicKey: bytesToHex(publicKey),
  authorityFipsPkHash: bytesToHex(keccak(publicKey)),
  blob: blobHex,
  signature: bytesToHex(signature),
};
writeFileSync(new URL('../test/fixtures/e2e_permit.json', import.meta.url),
  JSON.stringify(fixture, null, 2) + '\n');
console.log('digest', fixture.digest);
console.log('authorityPkHash', fixture.authorityPkHash);
console.log('blob bytes', (blobHex.length - 2) / 2, 'sig bytes', signature.length);
