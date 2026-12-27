#!/usr/bin/env node
// Chapel (chain 97) end-to-end test launch calldata builder.
// Signs a launch permit with the PUBLIC fixed test seed (same key pinned on
// Chapel) and ABI-encodes Launchpad.launch(...) for a clearly-labelled test
// token. Writes calldata hex to the file named by argv[2] and prints JSON
// metadata (no secrets: the test seed is public, the deployer key is never
// read here). Sending is done by the caller with cast.
import { writeFileSync } from 'node:fs';
import { keccak_256 } from '../vendor-verity/js/node_modules/@noble/hashes/sha3.js';
import {
  keygen, sign, verify, publicKeyToBlob65, hexToBytes, bytesToHex,
} from '../vendor-verity/js/mldsa65.js';

const CHAIN_ID = 97n;
const PERMIT_ADDRESS = '0x431CD7ccd0CC31561024D4A76817E35380992769';
const LAUNCHPAD = '0x4E3562a9974Bff01b578014Be61887721cc082Dc';
const LAUNCHER = process.env.LAUNCHER;
if (!LAUNCHER) throw new Error('LAUNCHER env required');
const NONCE = BigInt(process.env.NONCE ?? '202612272100');
const EXPIRY = BigInt(Math.floor(Date.now() / 1000) + 3600);
const NAME = 'PQLaunch Chapel Test';
const SYMBOL = 'PQT';
const SUPPLY = 1_000_000_000n * 10n ** 18n;
const TEST_SEED = new Uint8Array(32).fill(0x11); // public test seed

const utf8 = (s) => new TextEncoder().encode(s);
const keccak = (b) => keccak_256(b);
const word = (n) => hexToBytes('0x' + BigInt(n).toString(16).padStart(64, '0'));
const concat = (...ps) => Uint8Array.from(ps.flatMap((p) => [...p]));
const pad32 = (b) => concat(b, new Uint8Array((32 - (b.length % 32)) % 32));
const encBytes = (b) => concat(word(b.length), pad32(b));
const encString = (s) => encBytes(utf8(s));

const metadataHash = keccak(utf8('pqlaunch chapel e2e test 2026-12-27'));
const launchParamsHash = keccak(concat(
  keccak(utf8(NAME)), keccak(utf8(SYMBOL)), word(SUPPLY), word(BigInt(LAUNCHER)), metadataHash,
));
const digest = keccak(concat(
  keccak(utf8('PQ-BSC LaunchPermit v1')), word(CHAIN_ID), word(BigInt(PERMIT_ADDRESS)),
  word(BigInt(LAUNCHER)), launchParamsHash, word(NONCE), word(EXPIRY),
));

const { publicKey, secretKey } = keygen(TEST_SEED);
const blob = hexToBytes(publicKeyToBlob65(publicKey));
const signature = sign(digest, secretKey, { deterministic: true });
if (!verify(signature, digest, publicKey)) throw new Error('off-chain verify failed');

// launch(bytes,(string,string,uint256,address,bytes32),(address,bytes32,uint256,uint256),bytes)
const selector = keccak(utf8(
  'launch(bytes,(string,string,uint256,address,bytes32),(address,bytes32,uint256,uint256),bytes)',
)).slice(0, 4);
const paramsTail = concat(
  word(160), word(160 + encString(NAME).length), word(SUPPLY), word(BigInt(LAUNCHER)), metadataHash,
  encString(NAME), encString(SYMBOL),
);
// Permit tuple is fully static, so it is encoded inline in the head.
const permitInline = concat(word(BigInt(LAUNCHER)), launchParamsHash, word(NONCE), word(EXPIRY));
const headSize = 32 + 32 + permitInline.length + 32;
const offPk = headSize;
const offParams = offPk + encBytes(blob).length;
const offSig = offParams + paramsTail.length;
const calldata = concat(
  selector, word(offPk), word(offParams), permitInline, word(offSig),
  encBytes(blob), paramsTail, encBytes(signature),
);

writeFileSync(process.argv[2], bytesToHex(calldata));
console.log(JSON.stringify({
  warning: 'TEST TOKEN on Chapel testnet, public test authority key',
  launchpad: LAUNCHPAD, launcher: LAUNCHER, name: NAME, symbol: SYMBOL,
  nonce: NONCE.toString(), expiry: EXPIRY.toString(),
  launchParamsHash: bytesToHex(launchParamsHash),
  authorityPkHash: bytesToHex(keccak(blob)),
  calldataBytes: calldata.length,
}, null, 2));
