#!/usr/bin/env node
// Signs a LaunchPermit digest for an arbitrary deployment, using the same
// PUBLIC fixed test seed as tools/gen_e2e_vector.mjs. For local anvil smoke
// tests only — this key must never be a real launch authority.
//
// Env: CHAIN_ID, PERMIT_ADDRESS, LAUNCHER, NONCE (default 1),
//      EXPIRY (default 1900000000)
// Prints JSON: { launchParamsHash, digest, authorityPkHash, blob, signature }
import { readFileSync } from 'node:fs';
import { keccak_256 } from '../vendor-verity/js/node_modules/@noble/hashes/sha3.js';
import {
  parseOperatorAddress, parseOperatorUint, parseTestSeedChainId, operatorWordHex,
  refuseSameAddress,
} from './operator_input.mjs';
import {
  keygen, sign, verify, publicKeyToBlob65, hexToBytes, bytesToHex,
} from '../vendor-verity/js/mldsa65.js';

// Pass 37: strict env parsing. BigInt('') is 0n, so blank env used to
// sign for the zero address silently; any CHAIN_ID (incl. mainnet 56)
// was accepted for the public test seed. Both now fail closed.
const CHAIN_ID = parseTestSeedChainId('CHAIN_ID', process.env.CHAIN_ID);
const PERMIT_ADDRESS = parseOperatorAddress('PERMIT_ADDRESS', process.env.PERMIT_ADDRESS);
const LAUNCHER = parseOperatorAddress('LAUNCHER', process.env.LAUNCHER);
const NONCE = parseOperatorUint('NONCE', process.env.NONCE, { defaultValue: '1' });
const EXPIRY = parseOperatorUint('EXPIRY', process.env.EXPIRY, { defaultValue: '1900000000' });
// Pass 44: an already-expired expiry (or launcher == permit contract)
// only mints a dead permit; fail before signing instead of printing one.
if (EXPIRY <= BigInt(Math.floor(Date.now() / 1000))) {
  throw new Error('EXPIRY: must be in the future');
}
refuseSameAddress('LAUNCHER', LAUNCHER, 'PERMIT_ADDRESS', PERMIT_ADDRESS);
const TEST_SEED = new Uint8Array(32).fill(0x11); // public test seed

const utf8 = (s) => new TextEncoder().encode(s);
const keccak = (bytes) => keccak_256(bytes);
const wordUint = (n) => hexToBytes('0x' + operatorWordHex('word', n));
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
// Pass 37: fail fast if the vendored signer drifted from the pinned
// fixture key (anvil_smoke deploys with the fixture hash; a drifted
// signer would otherwise only fail at consumePermit).
const fixture = JSON.parse(
  readFileSync(new URL('../test/fixtures/e2e_permit.json', import.meta.url), 'utf8'));
// Pass 44: shape-check + case-normalize the pinned hash (an uppercase
// fixture hash used to read as signer drift), and pin blob/sig sizes.
if (typeof fixture.authorityPkHash !== 'string' ||
    !/^0x[0-9a-fA-F]{64}$/.test(fixture.authorityPkHash)) {
  throw new Error('fixture.authorityPkHash is not 32 bytes of hex');
}
if (bytesToHex(keccak(hexToBytes(blobHex))) !==
    fixture.authorityPkHash.toLowerCase()) {
  throw new Error('signer pk hash != fixture authorityPkHash; vendored signer drifted');
}
if ((blobHex.length - 2) / 2 !== 38112) {
  throw new Error(`expanded pk blob ${(blobHex.length - 2) / 2} != 38112 bytes`);
}
const signature = sign(digest, secretKey, { deterministic: true });
if (signature.length !== 3309) {
  throw new Error(`signature ${signature.length} != 3309 bytes`);
}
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
