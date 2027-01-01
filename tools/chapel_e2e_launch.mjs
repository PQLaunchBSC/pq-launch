#!/usr/bin/env node
// Chapel (chain 97) end-to-end test launch calldata builder.
// Signs a launch permit with the PUBLIC fixed test seed (same key pinned on
// Chapel) and ABI-encodes Launchpad.launch(...) for a clearly-labelled test
// token. Writes calldata hex to the file named by argv[2] and prints JSON
// metadata (no secrets: the test seed is public, the deployer key is never
// read here). Sending is done by the caller with cast.
import { readFileSync, writeFileSync } from 'node:fs';
import { keccak_256 } from '../vendor-verity/js/node_modules/@noble/hashes/sha3.js';
import {
  keygen, sign, verify, publicKeyToBlob65, hexToBytes, bytesToHex,
} from '../vendor-verity/js/mldsa65.js';
import {
  parseOperatorAddress, parseOperatorUint, operatorWordHex,
  refuseSameAddress, validateChapelDeployment,
} from './operator_input.mjs';

const CHAIN_ID = 97n;
const PERMIT_ADDRESS = '0x431CD7ccd0CC31561024D4A76817E35380992769';
const LAUNCHPAD = '0x4E3562a9974Bff01b578014Be61887721cc082Dc';
// Pass 37: strict parsing (blank/oversized values used to sign for the
// zero address or widen ABI words), exactly one output path, and the
// hardcoded stack cross-checked against deployments/chapel.json at
// runtime (pass 13 pinned them in tests only).
if (process.argv.length !== 3) {
  throw new Error('usage: LAUNCHER=0x... node tools/chapel_e2e_launch.mjs <calldata-output-file>');
}
const LAUNCHER = parseOperatorAddress('LAUNCHER', process.env.LAUNCHER);
const NONCE = parseOperatorUint('NONCE', process.env.NONCE, { defaultValue: '202612272100' });
const chapel = JSON.parse(
  readFileSync(new URL('../deployments/chapel.json', import.meta.url), 'utf8'));
// Pass 44: shape-validate the deployment record (missing/mistyped fields
// used to raw-crash) and refuse a launcher that is the stack itself.
const chapelAuthorityPkHash = validateChapelDeployment(chapel, {
  chainId: CHAIN_ID, permitAddress: PERMIT_ADDRESS, launchpad: LAUNCHPAD,
});
refuseSameAddress('LAUNCHER', LAUNCHER, 'LAUNCHPAD', LAUNCHPAD);
refuseSameAddress('LAUNCHER', LAUNCHER, 'PERMIT_ADDRESS', PERMIT_ADDRESS);
const EXPIRY = BigInt(Math.floor(Date.now() / 1000) + 3600);
const NAME = 'PQLaunch Chapel Test';
const SYMBOL = 'PQT';
const SUPPLY = 1_000_000_000n * 10n ** 18n;
const TEST_SEED = new Uint8Array(32).fill(0x11); // public test seed

const utf8 = (s) => new TextEncoder().encode(s);
const keccak = (b) => keccak_256(b);
const word = (n) => hexToBytes('0x' + operatorWordHex('word', n));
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
if (bytesToHex(keccak(blob)) !== chapelAuthorityPkHash) {
  throw new Error('signer pk hash != chapel authorityPkHash; vendored signer drifted');
}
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

// 'wx': never clobber an existing file (or follow a symlink onto one);
// the calldata carries a live permit signature, so keep it owner-only.
writeFileSync(process.argv[2], bytesToHex(calldata), { flag: 'wx', mode: 0o600 });
console.log(JSON.stringify({
  warning: 'TEST TOKEN on Chapel testnet, public test authority key',
  launchpad: LAUNCHPAD, launcher: LAUNCHER, name: NAME, symbol: SYMBOL,
  nonce: NONCE.toString(), expiry: EXPIRY.toString(),
  launchParamsHash: bytesToHex(launchParamsHash),
  authorityPkHash: bytesToHex(keccak(blob)),
  calldataBytes: calldata.length,
}, null, 2));
