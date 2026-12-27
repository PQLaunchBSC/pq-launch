#!/usr/bin/env node
// Signs a LaunchPermit digest for an arbitrary deployment, using the same
// PUBLIC fixed test seed as tools/gen_e2e_vector.mjs. For local anvil smoke
// tests only — this key must never be a real launch authority.
//
// Env: CHAIN_ID, PERMIT_ADDRESS, LAUNCHER, NONCE (default 1),
//      EXPIRY (default 1900000000)
// Prints JSON: { launchParamsHash, digest, authorityPkHash, blob, signature }
import { keccak_256 } from '../vendor-verity/js/node_modules/@noble/hashes/sha3.js';
import {
  keygen, sign, verify, publicKeyToBlob65, hexToBytes, bytesToHex,
} from '../vendor-verity/js/mldsa65.js';

const CHAIN_ID = BigInt(process.env.CHAIN_ID);
const PERMIT_ADDRESS = process.env.PERMIT_ADDRESS;
const LAUNCHER = process.env.LAUNCHER;
const NONCE = BigInt(process.env.NONCE ?? '1');
const EXPIRY = BigInt(process.env.EXPIRY ?? '1900000000');
const TEST_SEED = new Uint8Array(32).fill(0x11); // public test seed

const utf8 = (s) => new TextEncoder().encode(s);
const keccak = (bytes) => keccak_256(bytes);
const wordUint = (n) => hexToBytes('0x' + n.toString(16).padStart(64, '0'));
const wordAddr = (a) => wordUint(BigInt(a));
const concat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));

// Same launch params as the e2e fixture (creator = launcher).
const launchParamsHash = keccak(concat(
  keccak(utf8('Quantum Cat')),
  keccak(utf8('QCAT')),
  wordUint(1_000_000_000n * 10n ** 18n),
  wordAddr(LAUNCHER),
  keccak(utf8('ipfs://example')),
));
const digest = keccak(concat(
  keccak(utf8('PQ-BSC LaunchPermit v1')),
  wordUint(CHAIN_ID),
  wordAddr(PERMIT_ADDRESS),
  wordAddr(LAUNCHER),
  launchParamsHash,
  wordUint(NONCE),
  wordUint(EXPIRY),
));

const { publicKey, secretKey } = keygen(TEST_SEED);
const blobHex = publicKeyToBlob65(publicKey);
const signature = sign(digest, secretKey, { deterministic: true });
if (!verify(signature, digest, publicKey)) throw new Error('off-chain verify failed');

console.log(JSON.stringify({
  warning: 'TEST VECTOR ONLY - public fixed seed',
  chainId: Number(CHAIN_ID),
  permitAddress: PERMIT_ADDRESS,
  launcher: LAUNCHER,
  nonce: Number(NONCE),
  expiry: Number(EXPIRY),
  launchParamsHash: bytesToHex(launchParamsHash),
  digest: bytesToHex(digest),
  authorityPkHash: bytesToHex(keccak(hexToBytes(blobHex))),
  blob: blobHex,
  signature: bytesToHex(signature),
}));
