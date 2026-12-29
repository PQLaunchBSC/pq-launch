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
  deriveMetadataHash,
  verifyAuthorityPk,
  decodeAuthorityPkResponse,
  encodeTakeoverPropose,
  encodeTakeoverVote,
  encodeTakeoverWithdraw,
  encodeTakeoverExecute,
  encodeTakeoverProposal,
  decodeTakeoverProposal,
  decodeTakeoverStatus,
  decodeBool,
  takeoverBarMet,
  decodeTokenListResponse,
  decodePermitIssueResponse,
  PERMIT_SIGNATURE_BYTES,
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
  // RevenueTakeover selectors, pinned against cast sig.
  assert.equal(SELECTORS.takeoverPropose, '0xe8f15864');
  assert.equal(SELECTORS.takeoverVote, '0xd46a5d7e');
  assert.equal(SELECTORS.takeoverWithdraw, '0x2e1a7d4d');
  assert.equal(SELECTORS.takeoverExecute, '0xfe0d94c1');
  assert.equal(SELECTORS.takeoverProposal, '0x013cf08b');
  assert.equal(SELECTORS.takeoverLatest, '0xf4e23e6d');
  assert.equal(SELECTORS.takeoverStatus, '0x42d21ef7');
  assert.equal(SELECTORS.takeoverPassed, '0x0a0155e5');
  assert.equal(SELECTORS.takeoverForVotesNeeded, '0x228582d6');
  assert.equal(SELECTORS.takeoverLockedOf, '0xb0a41b3e');
  assert.equal(SELECTORS.takeoverVotedFor, '0xeefc0899');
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

test('decodeAuthorityPkResponse verifies against the pinned hash', () => {
  const blob = new Uint8Array(38112).fill(0x2a);
  const hash = bytesToHex(keccak256(blob));
  const good = {
    chainId: 97,
    authorityPkHash: hash,
    authorityPk: bytesToHex(blob),
    bytes: 38112,
  };
  assert.deepEqual(decodeAuthorityPkResponse(good, hash), blob);
  // Response for a different deployment: its own hash field disagrees
  // with the pinned hash even though the blob is self-consistent.
  const other = new Uint8Array(38112).fill(0x2b);
  const otherHash = bytesToHex(keccak256(other));
  assert.throws(
    () =>
      decodeAuthorityPkResponse(
        { authorityPkHash: otherHash, authorityPk: bytesToHex(other), bytes: 38112 },
        hash,
      ),
    /does not match the pinned hash/,
  );
  // Tampered blob under the correct hash field.
  const tampered = Uint8Array.from(blob);
  tampered[38111] ^= 1;
  assert.throws(
    () =>
      decodeAuthorityPkResponse(
        { authorityPkHash: hash, authorityPk: bytesToHex(tampered), bytes: 38112 },
        hash,
      ),
    /does not hash/,
  );
  assert.throws(
    () => decodeAuthorityPkResponse({ authorityPkHash: hash, authorityPk: '0x2a' }, hash),
    /38112 bytes/,
  );
  assert.throws(() => decodeAuthorityPkResponse(null, hash), /must be an object/);
});

test('takeover encoders lay out words and reject bad input', () => {
  const bene = '0x2222222222222222222222222222222222222222';
  assert.equal(
    encodeTakeoverPropose(LAUNCHER, bene),
    SELECTORS.takeoverPropose +
      '0'.repeat(24) + LAUNCHER.slice(2) +
      '0'.repeat(24) + bene.slice(2),
  );
  const vote = encodeTakeoverVote(3n, true, 100n);
  assert.equal(vote.slice(0, 10), SELECTORS.takeoverVote);
  assert.equal(BigInt('0x' + vote.slice(10, 74)), 3n);
  assert.equal(BigInt('0x' + vote.slice(74, 138)), 1n);
  assert.equal(BigInt('0x' + vote.slice(138)), 100n);
  assert.equal(encodeTakeoverVote(3n, false, 1n).slice(74, 138), '0'.repeat(64));
  assert.equal(encodeTakeoverWithdraw(1n).length, 2 + 8 + 64);
  assert.equal(encodeTakeoverExecute(1n).length, 2 + 8 + 64);
  assert.equal(encodeTakeoverProposal(1n).slice(0, 10), SELECTORS.takeoverProposal);
  assert.throws(() => encodeTakeoverVote(0n, true, 1n)); // ids start at 1
  assert.throws(() => encodeTakeoverVote(1n, true, 0n));
  assert.throws(() => encodeTakeoverVote(1n, 'yes', 1n));
  assert.throws(() => encodeTakeoverPropose(LAUNCHER, '0x123'));
  assert.throws(() => encodeTakeoverExecute(-1n));
});

test('takeover proposal/status/bool decoders are strict', () => {
  const w = (v) => v.toString(16).padStart(64, '0');
  const hex =
    '0x' +
    w(BigInt(LAUNCHER)) +
    w(0x3333333333333333333333333333333333333333n) +
    w(0x2222222222222222222222222222222222222222n) +
    w(BigInt(LAUNCHER)) +
    w(1893456000n) +
    w(1000n) +
    w(350n) +
    w(100n) +
    w(0n);
  const p = decodeTakeoverProposal(hex);
  assert.equal(p.token, LAUNCHER);
  assert.equal(p.votingEnd, 1893456000n);
  assert.equal(p.forVotes, 350n);
  assert.equal(p.executed, false);
  // High bits in an address word, oversized votingEnd, non-bool
  // executed, and wrong length all fail instead of rendering.
  assert.throws(() => decodeTakeoverProposal('0x' + w(1n << 160n) + hex.slice(74)));
  assert.throws(() => decodeTakeoverProposal(hex.slice(0, -64) + w(2n)));
  assert.throws(() => decodeTakeoverProposal('0x1234'));
  assert.equal(decodeTakeoverStatus('0x' + w(0n)), 'Voting');
  assert.equal(decodeTakeoverStatus('0x' + w(5n)), 'Expired');
  assert.throws(() => decodeTakeoverStatus('0x' + w(6n)));
  assert.equal(decodeBool('0x' + w(1n)), true);
  assert.throws(() => decodeBool('0x' + w(2n)));
});

test('takeoverBarMet mirrors the 35% + two-thirds bar', () => {
  assert.equal(takeoverBarMet(350n, 100n, 350n), true); // exactly at both bars
  assert.equal(takeoverBarMet(349n, 0n, 350n), false); // under 35% of supply
  assert.equal(takeoverBarMet(350n, 176n, 350n), false); // under 2/3 of cast
  assert.equal(takeoverBarMet(352n, 176n, 350n), true);
  assert.throws(() => takeoverBarMet(-1n, 0n, 350n));
});

test('decodeTokenListResponse validates deployment, shape, duplicates', () => {
  const permitAddress = '0x' + '11'.repeat(20);
  const token = {
    name: 'Quantum Cat',
    symbol: 'QCAT',
    token: '0x' + 'Aa'.repeat(20),
    creator: '0x' + '22'.repeat(20),
    launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1',
    blockNumber: '12345',
    transactionHash: '0x' + 'ef'.repeat(32),
  };
  const good = { chainId: 97, permitAddress, tokens: [token] };
  const out = decodeTokenListResponse(good, { chainId: 97, permitAddress });
  assert.equal(out.length, 1);
  assert.equal(out[0].token, token.token.toLowerCase());
  assert.deepEqual(
    decodeTokenListResponse({ chainId: 97, permitAddress, tokens: [] }, { chainId: 97, permitAddress }),
    [],
  );
  const bad = (json) =>
    assert.throws(() => decodeTokenListResponse(json, { chainId: 97, permitAddress }));
  bad({ ...good, chainId: 56 }); // mainnet response on testnet page
  bad({ ...good, permitAddress: '0x' + '33'.repeat(20) });
  bad({ ...good, tokens: [{ ...token, token: '0x1234' }] });
  bad({ ...good, tokens: [{ ...token, name: '' }] });
  // Pass 12: unbounded / display-spoofing metadata must not render.
  bad({ ...good, tokens: [{ ...token, name: 'X'.repeat(257) }] });
  bad({ ...good, tokens: [{ ...token, symbol: 'S'.repeat(65) }] });
  bad({ ...good, tokens: [{ ...token, name: 'Evil\u202Etxt' }] }); // bidi override
  bad({ ...good, tokens: [{ ...token, name: 'Line1\nFAKE' }] }); // log forgery
  bad({ ...good, tokens: Array(5001).fill(token) });
  bad({ ...good, tokens: [{ ...token, nonce: 1 }] });
  bad({ ...good, tokens: [token, token] }); // duplicate token + params
  bad({ ...good, tokens: [token, { ...token, token: '0x' + '44'.repeat(20) }] }); // dup params
  bad(null);
});

test('decodePermitIssueResponse binds response to the exact request', () => {
  const now = 1893456000;
  const body = buildPermitRequest({
    launcher: LAUNCHER,
    name: 'Quantum Cat',
    symbol: 'QCAT',
    totalSupply: 1000000n * 10n ** 18n,
    metadataHash: HASH,
  });
  const good = {
    permit: {
      launcher: LAUNCHER,
      launchParamsHash: '0x' + 'cd'.repeat(32),
      nonce: '7',
      expiry: now + 3600,
    },
    params: { ...body },
    signature: '0x' + '5a'.repeat(PERMIT_SIGNATURE_BYTES),
    logSeq: 3,
  };
  const out = decodePermitIssueResponse(good, body, now);
  assert.equal(out.params.totalSupply, 1000000n * 10n ** 18n);
  assert.equal(out.permit.nonce, 7n);
  assert.equal(out.permit.expiry, BigInt(now + 3600));
  assert.equal(out.logSeq, 3);
  const bad = (json) =>
    assert.throws(() => decodePermitIssueResponse(json, body, now));
  // Substituted params: the API must not get the user to sign a
  // different launch than they typed.
  bad({ ...good, params: { ...body, name: 'Other' } });
  bad({ ...good, params: { ...body, totalSupply: '1' } });
  bad({ ...good, params: { ...body, creator: '0x' + '22'.repeat(20) } });
  bad({ ...good, permit: { ...good.permit, launcher: '0x' + '22'.repeat(20) } });
  bad({ ...good, params: { ...body, metadataHash: '0x' + 'ef'.repeat(32) } });
  // Expired, zero params hash, short signature, malformed fields.
  bad({ ...good, permit: { ...good.permit, expiry: now } });
  bad({ ...good, permit: { ...good.permit, launchParamsHash: '0x' + '00'.repeat(32) } });
  bad({ ...good, signature: '0x1234' });
  bad({ ...good, permit: { ...good.permit, nonce: 'x' } });
  bad({ ...good, logSeq: -1 });
  bad(null);
  bad({ ...good, params: null });
});

test('deriveMetadataHash is non-zero, deterministic, param-bound (pass 12)', () => {
  const base = { launcher: LAUNCHER, name: 'Quantum Cat', symbol: 'QCAT', totalSupply: 1000n };
  const h = deriveMetadataHash(base);
  assert.match(h, /^0x[0-9a-f]{64}$/);
  assert.notEqual(h, '0x' + '00'.repeat(32));
  assert.equal(deriveMetadataHash(base), h);
  assert.notEqual(deriveMetadataHash({ ...base, name: 'Other' }), h);
  assert.notEqual(deriveMetadataHash({ ...base, totalSupply: 1001n }), h);
  // The request the page builds with it must pass buildPermitRequest,
  // and a zero hash must fail in the page, not at the API.
  buildPermitRequest({ ...base, metadataHash: h });
  assert.throws(() =>
    buildPermitRequest({ ...base, metadataHash: '0x' + '00'.repeat(32) }));
});
