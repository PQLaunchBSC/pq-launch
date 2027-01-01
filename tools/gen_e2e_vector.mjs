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
import { existsSync, lstatSync, readFileSync, writeFileSync } from 'node:fs';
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
const wordUint = (n) => {
  if (n < 0n || n >= 2n ** 256n) throw new Error('word outside uint256 range');
  return hexToBytes('0x' + n.toString(16).padStart(64, '0'));
};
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
// Pass 44: pin sizes before anything is rendered/written — a drifted
// signer producing a short blob/sig must fail here, not be re-pinned
// by --force as the new fixture.
if (publicKey.length !== 1952) throw new Error(`pk ${publicKey.length} != 1952`);
if ((blobHex.length - 2) / 2 !== 38112) {
  throw new Error(`expanded pk blob ${(blobHex.length - 2) / 2} != 38112 bytes`);
}
if (signature.length !== 3309) {
  throw new Error(`signature ${signature.length} != 3309 bytes`);
}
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
// Pass 37: the fixture is a pinned test vector. Regeneration must be
// byte-identical; a difference means the vendored signer or the
// encoding drifted, and silently re-pinning would hide exactly that.
// Inspect the diff first, then re-run with --force to accept it.
const outUrl = new URL('../test/fixtures/e2e_permit.json', import.meta.url);
const rendered = JSON.stringify(fixture, null, 2) + '\n';
const force = process.argv[2] === '--force';
if (process.argv.length > 3 || (process.argv[2] !== undefined && !force)) {
  throw new Error('usage: node tools/gen_e2e_vector.mjs [--force]');
}
// Pass 44: never write through a symlink at the fixture path — --force
// would otherwise overwrite whatever the link points at.
if (existsSync(outUrl) && lstatSync(outUrl).isSymbolicLink()) {
  throw new Error('test/fixtures/e2e_permit.json is a symlink; refusing to write through it');
}
if (existsSync(outUrl) && readFileSync(outUrl, 'utf8') !== rendered && !force) {
  throw new Error(
    'regenerated fixture differs from the pinned test/fixtures/e2e_permit.json; ' +
    'refusing to re-pin silently (inspect the drift, then --force)');
}
writeFileSync(outUrl, rendered);
console.log('digest', fixture.digest);
console.log('authorityPkHash', fixture.authorityPkHash);
console.log('blob bytes', (blobHex.length - 2) / 2, 'sig bytes', signature.length);
