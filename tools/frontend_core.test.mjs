import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  SELECTORS,
  encodeLaunch,
  encodeQuoteBuy,
  encodeBuy,
  encodeSell,
  encodeApprove,
  decodeQuoteBuy,
  decodeQuoteSell,
  decodeUint256,
  applySlippageBps,
  parseUnits,
  formatUnits,
  buildPermitRequest,
  verifyAuthorityPk,
} from './frontend_core.mjs';
import { keccak256, bytesToHex, hexToBytes } from './keccak.mjs';

const LAUNCHER = '0x1111111111111111111111111111111111111111';
const HASH = '0x' + 'ab'.repeat(32);

function wordAt(bytes, byteOffset) {
  return BigInt(bytesToHex(bytes.slice(byteOffset, byteOffset + 32)));
}

test('selectors match cast sig known answers', () => {
  assert.equal(SELECTORS.launch, '0x9aa663a0');
  assert.equal(SELECTORS.quoteBuy, '0x4beb394c');
  assert.equal(SELECTORS.buy, '0xd96a094a');
  assert.equal(SELECTORS.sell, '0xd79875eb');
  assert.equal(SELECTORS.approve, '0x095ea7b3');
});

test('encodeLaunch lays out head, inline permit, and tails', () => {
  const pk = new Uint8Array(100).fill(0x07);
  const sig = new Uint8Array(65).fill(0x09);
  const calldata = hexToBytes(
    encodeLaunch({
      authorityPk: pk,
      params: {
        name: 'Test Token',
        symbol: 'TT',
        totalSupply: 1_000_000n * 10n ** 18n,
        creator: LAUNCHER,
        metadataHash: HASH,
      },
      permit: { launcher: LAUNCHER, launchParamsHash: HASH, nonce: 7n, expiry: 1893456000n },
      signature: sig,
    }),
  );
  assert.equal(bytesToHex(calldata.slice(0, 4)), SELECTORS.launch);
  const args = calldata.slice(4);
  const offPk = Number(wordAt(args, 0));
  const offParams = Number(wordAt(args, 32));
  // Permit tuple inline in the head, not behind an offset.
  assert.equal(wordAt(args, 64), BigInt(LAUNCHER));
  assert.equal(bytesToHex(args.slice(96, 128)), HASH);
  assert.equal(wordAt(args, 128), 7n);
  assert.equal(wordAt(args, 160), 1893456000n);
  const offSig = Number(wordAt(args, 192));
  assert.equal(offPk, 224);
  assert.equal(wordAt(args, offPk), 100n);
  assert.ok(args.slice(offPk + 32, offPk + 132).every((b) => b === 0x07));
  // Params tail: string offsets relative to the tuple start.
  assert.equal(wordAt(args, offParams), 160n);
  assert.equal(wordAt(args, offParams + 64), 1_000_000n * 10n ** 18n);
  assert.equal(wordAt(args, offParams + 96), BigInt(LAUNCHER));
  const nameAt = offParams + 160;
  assert.equal(wordAt(args, nameAt), 10n);
  assert.equal(new TextDecoder().decode(args.slice(nameAt + 32, nameAt + 42)), 'Test Token');
  assert.equal(wordAt(args, offSig), 65n);
  assert.equal(args.length, offSig + 32 + 96); // 65 bytes padded to 96
});

test('encodeLaunch rejects empty pk/signature and bad fields', () => {
  const base = {
    authorityPk: new Uint8Array(4),
    params: { name: 'T', symbol: 'T', totalSupply: 1n, creator: LAUNCHER, metadataHash: HASH },
    permit: { launcher: LAUNCHER, launchParamsHash: HASH, nonce: 0n, expiry: 1n },
    signature: new Uint8Array(4),
  };
  assert.throws(() => encodeLaunch({ ...base, authorityPk: new Uint8Array(0) }));
  assert.throws(() => encodeLaunch({ ...base, signature: '0x' }));
  assert.throws(() => encodeLaunch({ ...base, params: { ...base.params, name: '' } }));
  assert.throws(() =>
    encodeLaunch({ ...base, permit: { ...base.permit, launcher: '0x123' } }),
  );
});

test('simple encoders and strict decoders', () => {
  assert.equal(encodeQuoteBuy(5n), SELECTORS.quoteBuy + '0'.repeat(63) + '5');
  assert.equal(encodeBuy(0n).length, 2 + 8 + 64);
  assert.equal(encodeSell(1n, 2n).length, 2 + 8 + 128);
  assert.equal(
    encodeApprove(LAUNCHER, 3n),
    SELECTORS.approve + '0'.repeat(24) + LAUNCHER.slice(2) + '0'.repeat(63) + '3',
  );
  const q = decodeQuoteBuy(
    '0x' + [1n, 2n, 3n, 4n].map((n) => n.toString(16).padStart(64, '0')).join(''),
  );
  assert.deepEqual(q, { effectiveIn: 1n, grossOut: 2n, netOut: 3n, refund: 4n });
  assert.deepEqual(decodeQuoteSell('0x' + '0'.repeat(63) + '5' + '0'.repeat(63) + '6'), {
    netIn: 5n,
    bnbOut: 6n,
  });
  assert.equal(decodeUint256('0x' + '0'.repeat(62) + 'ff'), 255n);
  assert.throws(() => decodeQuoteBuy('0x1234'));
  assert.throws(() => decodeUint256('0x' + '00'.repeat(64)));
  assert.throws(() => encodeBuy(-1n));
  assert.throws(() => encodeBuy(1n << 256n));
});

test('slippage floors and validates range', () => {
  assert.equal(applySlippageBps(10000n, 100), 9900n);
  assert.equal(applySlippageBps(101n, 100), 99n); // floored, never rounded up
  assert.equal(applySlippageBps(123n, 0), 123n);
  assert.equal(applySlippageBps(123n, 10000), 0n);
  assert.throws(() => applySlippageBps(1n, -1));
  assert.throws(() => applySlippageBps(1n, 10001));
  assert.throws(() => applySlippageBps(1n, 0.5));
});

test('parseUnits/formatUnits round-trip and reject typos', () => {
  assert.equal(parseUnits('1.5'), 15n * 10n ** 17n);
  assert.equal(parseUnits('0.000000000000000001'), 1n);
  assert.equal(parseUnits('1000000000'), 10n ** 27n);
  assert.equal(formatUnits(15n * 10n ** 17n), '1.5');
  assert.equal(formatUnits(1n), '0.000000000000000001');
  assert.equal(formatUnits(10n ** 18n), '1');
  assert.equal(formatUnits(parseUnits('123.456')), '123.456');
  for (const bad of ['', '-1', '1e3', '1,000', '.5', '1.', 'abc', '0.0000000000000000001']) {
    assert.throws(() => parseUnits(bad), bad);
  }
});

test('buildPermitRequest matches the permit API body shape', () => {
  const body = buildPermitRequest({
    launcher: LAUNCHER,
    name: 'Test',
    symbol: 'TT',
    totalSupply: 10n ** 27n,
    metadataHash: HASH,
  });
  assert.deepEqual(Object.keys(body).sort(), [
    'creator',
    'launcher',
    'metadataHash',
    'name',
    'symbol',
    'totalSupply',
  ]);
  assert.equal(body.creator, LAUNCHER);
  assert.equal(body.totalSupply, (10n ** 27n).toString());
  assert.throws(() =>
    buildPermitRequest({ launcher: LAUNCHER, name: 'T', symbol: 'T', totalSupply: 0n, metadataHash: HASH }),
  );
});

test('verifyAuthorityPk checks the pinned hash', () => {
  const blob = new Uint8Array(38112).fill(0x2a);
  const hash = bytesToHex(keccak256(blob));
  assert.equal(verifyAuthorityPk(blob, hash), true);
  assert.equal(verifyAuthorityPk(bytesToHex(blob), hash.toUpperCase().replace('0X', '0x')), true);
  const tampered = Uint8Array.from(blob);
  tampered[0] ^= 1;
  assert.equal(verifyAuthorityPk(tampered, hash), false);
});
