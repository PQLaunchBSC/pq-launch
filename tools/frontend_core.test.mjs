import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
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
  slippageMinOut,
  parseSlippageBps,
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
  collectTokenPages,
  decodePermitIssueResponse,
  PERMIT_SIGNATURE_BYTES,
  AUTHORITY_PK_BYTES,
  validateQuoteBuy,
  validateQuoteSell,
  parseWalletChainId,
  validateWalletAccounts,
  validateTxHash,
  validateTxReceipt,
  validateTakeoverSnapshot,
  assertTakeoverAction,
  parseProposalId,
  formatApiError,
  encodeDistributorOf,
  encodeCurveOf,
  encodePairOf,
  encodeAddressGetter,
  decodeAddress,
  classifyTakeoverBeneficiary,
  selector,
} from './frontend_core.mjs';
import { keccak256, bytesToHex, hexToBytes } from './keccak.mjs';
import { launchParamsHash } from './permit_signer.mjs';

// Real params hash for a buildPermitRequest body (pass 33: the
// decoder recomputes it, so fixtures must carry the true value;
// cross-importing the signer's mirror also pins the two
// implementations to each other).
const paramsHashFor = (body) =>
  launchParamsHash({ ...body, totalSupply: BigInt(body.totalSupply) });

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
  // Beneficiary-inspection selectors (pass 39), cast sig pinned.
  assert.equal(SELECTORS.distributorOf, '0x3f20b9b4');
  assert.equal(SELECTORS.curveOf, '0x05adc47e');
  assert.equal(SELECTORS.pairOf, '0xa7465bdb');
  assert.equal(SELECTORS.contractToken, '0xfc0c546a');
  assert.equal(SELECTORS.pairToken0, '0x0dfe1681');
  assert.equal(SELECTORS.pairToken1, '0xd21220a7');
  assert.equal(SELECTORS.creatorBeneficiary, '0x85fe18b0');
});

test('encodeLaunch lays out head, inline permit, and tails', () => {
  const pk = new Uint8Array(AUTHORITY_PK_BYTES).fill(0x07);
  const sig = new Uint8Array(PERMIT_SIGNATURE_BYTES).fill(0x09);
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
  assert.equal(wordAt(args, offPk), BigInt(AUTHORITY_PK_BYTES));
  assert.ok(args.slice(offPk + 32, offPk + 132).every((b) => b === 0x07));
  // Params tail: string offsets relative to the tuple start.
  assert.equal(wordAt(args, offParams), 160n);
  assert.equal(wordAt(args, offParams + 64), 1_000_000n * 10n ** 18n);
  assert.equal(wordAt(args, offParams + 96), BigInt(LAUNCHER));
  const nameAt = offParams + 160;
  assert.equal(wordAt(args, nameAt), 10n);
  assert.equal(new TextDecoder().decode(args.slice(nameAt + 32, nameAt + 42)), 'Test Token');
  assert.equal(wordAt(args, offSig), BigInt(PERMIT_SIGNATURE_BYTES));
  // 3309 bytes padded to a 32-byte multiple (3328).
  assert.equal(args.length, offSig + 32 + 3328);
});

test('encodeLaunch rejects empty pk/signature and bad fields', () => {
  const base = {
    authorityPk: new Uint8Array(AUTHORITY_PK_BYTES),
    params: { name: 'T', symbol: 'T', totalSupply: 1000n, creator: LAUNCHER, metadataHash: HASH },
    permit: { launcher: LAUNCHER, launchParamsHash: HASH, nonce: 1n, expiry: 1n },
    signature: new Uint8Array(PERMIT_SIGNATURE_BYTES),
  };
  assert.throws(() => encodeLaunch({ ...base, authorityPk: new Uint8Array(0) }));
  assert.throws(() => encodeLaunch({ ...base, signature: '0x' }));
  assert.throws(() => encodeLaunch({ ...base, params: { ...base.params, name: '' } }));
  assert.throws(() =>
    encodeLaunch({ ...base, permit: { ...base.permit, launcher: '0x123' } }),
  );
  // Pass 23: wrong-size pk/signature and guaranteed-revert params
  // fail in the encoder, not as a gas-paying on-chain revert.
  assert.throws(() => encodeLaunch({ ...base, authorityPk: new Uint8Array(100) }));
  assert.throws(() => encodeLaunch({ ...base, signature: new Uint8Array(65) }));
  assert.throws(() => encodeLaunch({ ...base, authorityPk: '0x' + '07'.repeat(100) }));
  assert.throws(() =>
    encodeLaunch({ ...base, params: { ...base.params, totalSupply: 0n } }));
  assert.throws(() =>
    encodeLaunch({ ...base, params: { ...base.params, creator: '0x' + '22'.repeat(20) } }));
  assert.throws(() =>
    encodeLaunch({ ...base, params: { ...base.params, metadataHash: '0x' + '00'.repeat(32) } }));
  assert.throws(() =>
    encodeLaunch({ ...base, permit: { ...base.permit, launchParamsHash: '0x' + '00'.repeat(32) } }));
  assert.throws(() =>
    encodeLaunch({ ...base, permit: { ...base.permit, nonce: 0n } }));
  assert.throws(() =>
    encodeLaunch({ ...base, params: { ...base.params, name: 'x'.repeat(257) } }));
  assert.throws(() =>
    encodeLaunch({ ...base, params: { ...base.params, symbol: 'x'.repeat(65) } }));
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

test('decodeTokenListResponse validates deployment, shape, duplicates, paging', () => {
  const permitAddress = '0x' + '11'.repeat(20);
  const token = {
    name: 'Quantum Cat',
    symbol: 'QCAT',
    token: '0x' + 'AA'.repeat(20),
    creator: '0x' + '22'.repeat(20),
    launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1',
    blockNumber: '12345',
    transactionHash: '0x' + 'ef'.repeat(32),
  };
  const good = { chainId: 97, permitAddress, tokens: [token], count: 1, nextAfter: null };
  const out = decodeTokenListResponse(good, { chainId: 97, permitAddress });
  assert.equal(out.tokens.length, 1);
  assert.equal(out.tokens[0].token, token.token.toLowerCase());
  assert.equal(out.count, 1);
  assert.equal(out.nextAfter, null);
  assert.deepEqual(
    decodeTokenListResponse(
      { chainId: 97, permitAddress, tokens: [], count: 0, nextAfter: null },
      { chainId: 97, permitAddress },
    ).tokens,
    [],
  );
  const bad = (json, opts = {}) =>
    assert.throws(() =>
      decodeTokenListResponse(json, { chainId: 97, permitAddress, ...opts }),
    );
  bad({ ...good, chainId: 56 }); // mainnet response on testnet page
  bad({ ...good, permitAddress: '0x' + '33'.repeat(20) });
  bad({ ...good, tokens: [{ ...token, token: '0x1234' }] });
  bad({ ...good, tokens: [{ ...token, name: '' }] });
  // Pass 12: unbounded / display-spoofing metadata must not render.
  bad({ ...good, tokens: [{ ...token, name: 'X'.repeat(257) }] });
  bad({ ...good, tokens: [{ ...token, symbol: 'S'.repeat(65) }] });
  bad({ ...good, tokens: [{ ...token, name: 'Evil\u202Etxt' }] }); // bidi override
  bad({ ...good, tokens: [{ ...token, name: 'Line1\nFAKE' }] }); // log forgery
  bad({ ...good, tokens: [{ ...token, nonce: 1 }] });
  bad({ ...good, tokens: [token, token], count: 2 }); // duplicate token + params
  bad(
    { ...good, tokens: [token, { ...token, token: '0x' + '44'.repeat(20) }], count: 2 },
  ); // dup params
  bad(null);
  // Pass 18 paging agreement: count/nextAfter must match the page
  // that was asked for — no looping cursor, no hidden entries.
  bad({ chainId: 97, permitAddress, tokens: [token] }); // pre-pagination shape
  bad({ ...good, count: 2 }); // short non-final page hides an entry
  bad({ ...good, nextAfter: 1 }); // cursor past a complete listing
  bad({ ...good, count: 0 }); // page longer than count
  bad(
    { chainId: 97, permitAddress, tokens: [token, token], count: 2, nextAfter: null },
    { limit: 1 },
  ); // page exceeds requested limit
  bad(good, { after: 1 }); // page served for the wrong offset
  const page = decodeTokenListResponse(
    { chainId: 97, permitAddress, tokens: [token], count: 3, nextAfter: 1 },
    { chainId: 97, permitAddress, after: 0, limit: 1 },
  );
  assert.equal(page.nextAfter, 1);
});

test('collectTokenPages walks pages, rejects drift/duplicates, reports truncation', async () => {
  const permitAddress = '0x' + '11'.repeat(20);
  const entry = (i) => ({
    name: `Token ${i}`,
    symbol: `TK${i}`,
    token: '0x' + String(i).padStart(40, '0'),
    creator: '0x' + '22'.repeat(20),
    launchParamsHash: '0x' + String(i).padStart(64, '0'),
    nonce: String(i),
    blockNumber: '1',
    transactionHash: '0x' + 'ef'.repeat(32),
  });
  const all = [entry(1), entry(2), entry(3)];
  const serve = (list) => async (after, limit) => ({
    chainId: 97,
    permitAddress,
    tokens: list.slice(after, after + limit),
    count: list.length,
    nextAfter: after + limit < list.length ? after + limit : null,
  });
  const walked = await collectTokenPages(serve(all), {
    chainId: 97, permitAddress, pageSize: 2,
  });
  assert.equal(walked.tokens.length, 3);
  assert.equal(walked.count, 3);
  assert.equal(walked.truncated, false);
  // Render cap: explicit truncation, and paging stops at the cap.
  let fetches = 0;
  const capped = await collectTokenPages(
    async (after, limit) => { fetches++; return serve(all)(after, limit); },
    { chainId: 97, permitAddress, pageSize: 2, maxTokens: 2 },
  );
  assert.equal(capped.tokens.length, 2);
  assert.equal(capped.truncated, true);
  assert.equal(fetches, 1);
  // Count moving mid-walk (offsets no longer mean the same entries).
  await assert.rejects(
    collectTokenPages(
      async (after, limit) => {
        const page = await serve(all)(after, limit);
        return after === 0 ? page : { ...page, count: 4, tokens: [entry(3), entry(4)], nextAfter: null };
      },
      { chainId: 97, permitAddress, pageSize: 2 },
    ),
    /count changed/,
  );
  // Duplicate across pages.
  await assert.rejects(
    collectTokenPages(serve([entry(1), entry(2), entry(1)]), {
      chainId: 97, permitAddress, pageSize: 2,
    }),
    /duplicate/,
  );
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
      launchParamsHash: paramsHashFor(body),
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
  // Pass 20: inside the 10-minute safety margin the page refuses
  // to race expiry through simulation + wallet approval + mining.
  bad({ ...good, permit: { ...good.permit, expiry: now + 60 } });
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

test('quote consistency + wallet response validation (pass 14)', () => {
  // Honest quotes pass, incl. exempt (zero-tax) and graduation refund.
  validateQuoteBuy({ effectiveIn: 90n, grossOut: 1000n, netOut: 990n, refund: 10n }, 100n);
  validateQuoteBuy({ effectiveIn: 100n, grossOut: 1000n, netOut: 1000n, refund: 0n }, 100n);
  validateQuoteSell({ netIn: 990n, bnbOut: 5n }, 1000n);
  // Wrong-chain / compromised RPC answers that would shrink min-out.
  assert.throws(() => validateQuoteBuy(
    { effectiveIn: 100n, grossOut: 1000n, netOut: 1n, refund: 0n }, 100n));
  assert.throws(() => validateQuoteBuy(
    { effectiveIn: 50n, grossOut: 1000n, netOut: 990n, refund: 0n }, 100n));
  assert.throws(() => validateQuoteBuy(
    { effectiveIn: 100n, grossOut: 0n, netOut: 0n, refund: 0n }, 100n));
  assert.throws(() => validateQuoteSell({ netIn: 1n, bnbOut: 5n }, 1000n));
  assert.throws(() => validateQuoteSell({ netIn: 1001n, bnbOut: 5n }, 1000n));

  assert.equal(parseWalletChainId('0x61'), 97);
  for (const bad of [97, '97', '0x', '0xZZ', null, '0x' + 'f'.repeat(20)]) {
    assert.throws(() => parseWalletChainId(bad));
  }
  assert.deepEqual(validateWalletAccounts([LAUNCHER]), [LAUNCHER]);
  for (const bad of [[], null, 'x', [42], ['0x1234'], [LAUNCHER, 'nope']]) {
    assert.throws(() => validateWalletAccounts(bad));
  }
  assert.equal(validateTxHash('0x' + 'AB'.repeat(32)), '0x' + 'ab'.repeat(32));
  for (const bad of [null, 42, '0x1234', 'sent']) {
    assert.throws(() => validateTxHash(bad));
  }
});

test('pass 15: takeover snapshot cross-field validation', () => {
  const proposal = {
    token: '0x' + '44'.repeat(20),
    distributor: '0x' + '55'.repeat(20),
    beneficiary: '0x' + '66'.repeat(20),
    proposer: LAUNCHER,
    votingEnd: 1893456000n,
    totalSupply: 1000n,
    forVotes: 350n,
    againstVotes: 100n,
    executed: false,
  };
  const good = { proposal, status: 'Voting', needed: 350n, locked: 10n };
  assert.equal(validateTakeoverSnapshot(good), true);
  assert.equal(
    validateTakeoverSnapshot({ ...good, status: 'Timelock', locked: 0n }),
    true,
  );
  const bad = (over) =>
    assert.throws(() => validateTakeoverSnapshot({ ...good, ...over }), /inconsistent/);
  bad({ needed: 0n }); // fabricated zero bar
  bad({ needed: 349n }); // not ceil(35% of supply)
  bad({ proposal: { ...proposal, forVotes: 950n } }); // tallies > supply
  bad({ proposal: { ...proposal, token: '0x' + '00'.repeat(20) } });
  bad({ proposal: { ...proposal, beneficiary: proposal.token } });
  bad({ proposal: { ...proposal, votingEnd: 0n } });
  bad({ locked: 451n }); // locked exceeds tallies
  bad({ status: 'Executed' }); // executed flag disagrees
  bad({ status: 'Failed' }); // bar met but status Failed
  bad({
    proposal: { ...proposal, forVotes: 100n, againstVotes: 0n },
    status: 'Executable',
    locked: 0n,
  }); // bar not met but status Executable
  assert.throws(() => takeoverBarMet(0n, 0n, 0n));
  // Zero / self beneficiary proposals revert on chain; reject early.
  assert.throws(() => encodeTakeoverPropose(LAUNCHER, '0x' + '00'.repeat(20)));
  assert.throws(() => encodeTakeoverPropose('0x' + '00'.repeat(20), LAUNCHER));
  assert.throws(() => encodeTakeoverPropose(LAUNCHER, LAUNCHER));
});

test('pass 15: takeover action gating by status', () => {
  assertTakeoverAction('vote', { status: 'Voting', locked: 0n });
  assert.throws(() => assertTakeoverAction('vote', { status: 'Failed', locked: 0n }));
  assert.throws(() => assertTakeoverAction('vote', { status: 'Timelock', locked: 0n }));
  assertTakeoverAction('withdraw', { status: 'Failed', locked: 5n });
  assert.throws(() => assertTakeoverAction('withdraw', { status: 'Voting', locked: 5n }));
  assert.throws(() => assertTakeoverAction('withdraw', { status: 'Failed', locked: 0n }));
  assertTakeoverAction('execute', { status: 'Executable', locked: 0n });
  // passed() is true during the timelock; execute must still wait.
  assert.throws(() => assertTakeoverAction('execute', { status: 'Timelock', locked: 0n }));
  assert.throws(() => assertTakeoverAction('execute', { status: 'Expired', locked: 0n }));
  assert.throws(() => assertTakeoverAction('bogus', { status: 'Voting', locked: 0n }));
});

test('pass 15: page wires snapshot validation, gating, global busy guard', () => {
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  assert.match(app, /validateTakeoverSnapshot\(\{ proposal, status, needed, locked \}\)/);
  assert.match(app, /assertTakeoverAction\('vote', proposal\)/);
  assert.match(app, /assertTakeoverAction\('withdraw', proposal\)/);
  assert.match(app, /assertTakeoverAction\('execute', proposal\)/);
  assert.match(app, /let actionInFlight = false/);
  assert.doesNotMatch(app, /encodeTakeoverPassed/);
});

test('pass 16: sell-flow ordering, wallet-before-read, launch residuals', () => {
  // Zero-payout sell quote: sell() would revert ZeroAmount after the
  // approve, leaving a live allowance; reject at quote time.
  assert.throws(() => validateQuoteSell({ netIn: 990n, bnbOut: 0n }, 1000n));
  assert.throws(() => validateQuoteBuy(
    { effectiveIn: 0n, grossOut: 0n, netOut: 0n, refund: 100n }, 100n));
  // Dust min-out must not floor to zero (no slippage protection).
  assert.equal(slippageMinOut(10000n, 100), 9900n);
  assert.throws(() => slippageMinOut(1n, 5000));
  assert.throws(() => slippageMinOut(100n, 10000));
  // Strict slippage field: '' was 0%, '0x10' was 16%, '1.005' rounded.
  assert.equal(parseSlippageBps('1'), 100);
  assert.equal(parseSlippageBps('0.5'), 50);
  assert.equal(parseSlippageBps(' 50 '), 5000);
  for (const bad of ['', '0x10', '1.005', '-1', '51', '1e1', '.5', 'abc']) {
    assert.throws(() => parseSlippageBps(bad), bad);
  }
  // Launch params the signer would refuse fail locally, before the
  // pk fetch / permit application.
  const base = { launcher: LAUNCHER, name: 'Test', symbol: 'TT', totalSupply: 10n ** 27n, metadataHash: HASH };
  buildPermitRequest(base);
  for (const bad of [
    { name: '' }, { name: ' Test' }, { name: 'x'.repeat(65) },
    { symbol: '' }, { symbol: 'x'.repeat(17) },
    { name: 'Bad\u202eName' }, { totalSupply: 10n ** 30n + 1n },
  ]) {
    assert.throws(() => buildPermitRequest({ ...base, ...bad }), JSON.stringify(bad, (k, v) => typeof v === 'bigint' ? v.toString() : v));
  }
  // Page wiring: wallet asserted before reads that pick tx targets /
  // before permit application; sell balance checked before approve;
  // buy/sell/launch simulated before send; fetch refuses redirects.
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const launchBody = app.slice(app.indexOf('async function launch()'));
  assert.ok(launchBody.indexOf('await assertWallet()') <
    launchBody.indexOf('/permits'));
  const sellBody = app.slice(app.indexOf('async function sell()'),
    app.indexOf('let issuedPermitCache'));
  assert.ok(sellBody.indexOf('encodeBalanceOf') <
    sellBody.indexOf('encodeApprove'));
  assert.match(app, /await simulate\(CONFIG\.demoCurve, data, bnbIn\)/);
  assert.match(app, /await simulate\(CONFIG\.demoCurve, data\)/);
  assert.match(app, /await simulate\(CONFIG\.launchpad, data\)/);
  assert.match(app, /redirect: 'error'/);
  assert.doesNotMatch(app, /Number\(\$\('slippage'\)\.value\)/);
});

test('pass 23: decoder numeric widths capped; nonce 0 refused', () => {
  const permitAddress = '0x' + '11'.repeat(20);
  const token = {
    name: 'Quantum Cat', symbol: 'QCAT', token: '0x' + '33'.repeat(20),
    creator: LAUNCHER, launchParamsHash: HASH, nonce: '1',
    blockNumber: '12345', transactionHash: '0x' + 'ef'.repeat(32),
  };
  const list = (t) => () => decodeTokenListResponse(
    { chainId: 97, permitAddress, tokens: [t], count: 1, nextAfter: null },
    { chainId: 97, permitAddress });
  // Unbounded / non-canonical decimals defeated the render bound.
  assert.throws(list({ ...token, nonce: '9'.repeat(79) }));
  assert.throws(list({ ...token, nonce: '01' }));
  assert.throws(list({ ...token, blockNumber: '9'.repeat(21) }));
  assert.throws(list({ ...token, blockNumber: '0123' }));
  assert.doesNotThrow(list({ ...token, nonce: '0' })); // launched nonce 0 exists on chain

  const now = 1893456000;
  const body = buildPermitRequest({
    launcher: LAUNCHER, name: 'Quantum Cat', symbol: 'QCAT',
    totalSupply: 1000n, metadataHash: HASH,
  });
  const good = {
    permit: { launcher: LAUNCHER, launchParamsHash: paramsHashFor(body), nonce: '7', expiry: now + 3600 },
    params: { ...body },
    signature: '0x' + '5a'.repeat(PERMIT_SIGNATURE_BYTES),
    logSeq: 1,
  };
  const issue = (json) => () => decodePermitIssueResponse(json, body, now);
  assert.throws(issue({ ...good, permit: { ...good.permit, nonce: '0' } }));
  assert.throws(issue({ ...good, permit: { ...good.permit, nonce: (1n << 256n).toString() } }));
  assert.throws(issue({ ...good, permit: { ...good.permit, nonce: '9'.repeat(5000) } }));
  assert.throws(issue({ ...good, params: { ...body, totalSupply: '9'.repeat(5000) } }));
  assert.throws(issue({ ...good, signature: '0x' + '5a'.repeat(100000) }));

  assert.throws(() => parseWalletChainId('0x' + 'f'.repeat(100)));
  assert.throws(() => parseUnits('9'.repeat(500), 18));
  assert.equal(parseUnits('1.5', 18), 15n * 10n ** 17n);
});

test('pass 24: launch permit reuse gated on receipt; fresh clock; inputs locked', () => {
  // Receipt classification: pending / success / reverted only, and
  // a receipt for a different hash (substituted to unlock reuse)
  // or without a status fails closed.
  assert.equal(validateTxReceipt(null, HASH), 'pending');
  assert.equal(
    validateTxReceipt({ transactionHash: HASH, status: '0x1' }, HASH),
    'success');
  assert.equal(
    validateTxReceipt({ transactionHash: HASH.toUpperCase().replace('0X', '0x'), status: '0x0' }, HASH),
    'reverted');
  assert.throws(() => validateTxReceipt(
    { transactionHash: '0x' + 'cd'.repeat(32), status: '0x0' }, HASH));
  assert.throws(() => validateTxReceipt({ transactionHash: HASH }, HASH));
  assert.throws(() => validateTxReceipt(
    { transactionHash: HASH, status: '0x01' }, HASH));
  assert.throws(() => validateTxReceipt('pending', HASH));
  assert.throws(() => validateTxReceipt(null, 'not-a-hash'));

  // Page wiring: sent launch hash recorded and receipt-checked
  // before reuse; untracked send refuses reuse; permit decode and
  // the final margin check use a fresh clock (the captured
  // nowSeconds predates two fetches of up to 15 s each); body-read
  // transport failures throw instead of masquerading as bad JSON;
  // all controls (inputs + dynamic buttons) lock during an action.
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  assert.match(app, /eth_getTransactionReceipt/);
  assert.match(app, /issuedPermitCache\.sentHash = hash/);
  assert.match(app, /issuedPermitCache\.sentUnknown = true/);
  assert.match(app, /e\.txMayHaveBeenSent = true/);
  assert.match(
    app,
    /decodePermitIssueResponse\(\s*json, body, Math\.floor\(Date\.now\(\) \/ 1000\)\)/);
  assert.match(app, /response body unreadable/);
  assert.match(app, /already have been issued for this address/);
  assert.match(app, /querySelectorAll\('button, input'\)/);
  assert.doesNotMatch(app, /for \(const \[other\] of ACTION_BUTTONS\)/);
});

test('pass 28: token-list forbidden set synced, encoder/validator residuals', () => {
  const permitAddress = '0x' + '11'.repeat(20);
  const token = {
    name: 'Quantum Cat', symbol: 'QCAT', token: '0x' + '33'.repeat(20),
    creator: '0x' + '22'.repeat(20), launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1', blockNumber: '12345', transactionHash: '0x' + 'ef'.repeat(32),
  };
  const good = { chainId: 97, permitAddress, tokens: [token], count: 1, nextAfter: null };
  // Pass 27 widened the forbidden set in buildPermitRequest but the
  // list decoder kept its older copy: bidi isolates, Arabic letter
  // mark, line separator, soft hyphen, braille blank, Hangul filler
  // all rendered. One shared set now.
  for (const ch of ['\u2066', '\u061c', '\u2028', '\u00ad', '\u2800', '\u3164', '\u115f']) {
    assert.throws(() => decodeTokenListResponse(
      { ...good, tokens: [{ ...token, name: `Evil${ch}Name` }] },
      { chainId: 97, permitAddress }), `U+${ch.codePointAt(0).toString(16)}`);
  }
  // Malformed quote fields fail closed instead of comparing false.
  assert.throws(() => validateQuoteSell({ netIn: 100n }, 100n), /bnbOut/);
  assert.throws(() => validateQuoteBuy(
    { effectiveIn: 100n, grossOut: 1000n, netOut: '990', refund: 0n }, 100n), /netOut/);
  assert.throws(() => validateQuoteBuy(null, 100n), /quote missing/);
  // Unknown takeover status must not pass the withdraw gate.
  assert.throws(
    () => assertTakeoverAction('withdraw', { status: 'Bogus', locked: 1n }),
    /unknown proposal status/);
  // Guaranteed-revert encoders refuse locally; approve(0) revoke stays.
  assert.throws(() => encodeApprove('0x' + '00'.repeat(20), 100n), /zero address/);
  assert.equal(encodeApprove(LAUNCHER, 0n).length, 2 + 8 + 128);
  assert.throws(() => encodeSell(0n, 0n), /positive/);
  // Typed amounts above uint256 are unencodable.
  assert.throws(() => parseUnits('9'.repeat(80)), /uint256/);
});

test('pass 28: keccak helpers, bounded error echo, metadata/pk bounds', () => {
  // bytesToHex used to encode non-bytes silently to invalid hex.
  assert.throws(() => bytesToHex([256, -1]), /Uint8Array/);
  assert.throws(() => bytesToHex('ab'), /Uint8Array/);
  assert.equal(bytesToHex(new Uint8Array([0, 255])), '0x00ff');
  // Error messages never echo a megabyte of untrusted input.
  for (const fn of [
    () => hexToBytes('0x' + 'zz'.repeat(100_000)),
    () => parseWalletChainId('0x' + 'f'.repeat(100_000)),
    () => encodeApprove('0x' + 'a'.repeat(100_000), 1n),
    () => encodeBuy(10n ** 100_000n),
  ]) {
    try { fn(); assert.fail('should throw'); }
    catch (err) { assert.ok(err.message.length < 200, err.message.slice(0, 80)); }
  }
  // deriveMetadataHash validates before hashing (the page calls it
  // as an argument to buildPermitRequest, i.e. before its caps).
  const base = { launcher: LAUNCHER, name: 'Quantum Cat', symbol: 'QCAT', totalSupply: 1000n };
  assert.throws(() => deriveMetadataHash({ ...base, name: undefined }), /name/);
  assert.throws(() => deriveMetadataHash({ ...base, name: 'x'.repeat(65) }), /64/);
  assert.throws(() => deriveMetadataHash({ ...base, launcher: '0x' + '00'.repeat(20) }), /zero/);
  assert.throws(() => deriveMetadataHash({ ...base, totalSupply: 10n ** 31n }), /1e30/);
  // verifyAuthorityPk pins the blob size before decode/hash.
  assert.throws(() => verifyAuthorityPk('0x' + 'aa'.repeat(100), HASH), /38112/);
  assert.throws(() => verifyAuthorityPk(new Uint8Array(10), HASH), /38112/);
});

test('pass 29: proposal id bounds, API error rendering, sparse token list', () => {
  assert.equal(parseProposalId('1'), 1n);
  assert.equal(parseProposalId(' 00042 '), 42n);
  assert.throws(() => parseProposalId('0'), /positive/);
  assert.throws(() => parseProposalId(''), /must be a number/);
  assert.throws(() => parseProposalId('1.5'), /must be a number/);
  assert.throws(() => parseProposalId('9'.repeat(79)), /uint256/);
  // Length-capped before conversion (a pasted megabyte of digits
  // used to go straight into BigInt()).
  assert.throws(() => parseProposalId('9'.repeat(100_000)), /must be a number/);
  assert.throws(() => parseSlippageBps('9'.repeat(100_000)), /slippage/);

  // The page interpolated json.error (an object) directly, so
  // every refusal rendered "[object Object]".
  assert.equal(
    formatApiError({
      error: {
        code: 'name_screening_failed',
        message: 'token name/symbol rejected by screening',
        reasons: ['reserved_name'],
      },
    }),
    'name_screening_failed (reserved_name): token name/symbol rejected by screening');
  assert.equal(
    formatApiError({ error: { code: 'live_permit_exists', message: 'wait' } }),
    'live_permit_exists: wait');
  assert.equal(formatApiError(null), null);
  assert.equal(formatApiError({ error: 'live_permit_exists' }), null);
  assert.equal(formatApiError({ error: { code: 'Not A Code!' } }), null);
  assert.equal(
    formatApiError({ error: { code: 'rate_limited', reasons: ['x'.repeat(100)] } }),
    'rate_limited');

  // A sparse tokens array used to decode to a sparse result and
  // throw a raw TypeError later in collectTokenPages.
  const entry = {
    name: 'Quantum Cat', symbol: 'QCAT', token: '0x' + '33'.repeat(20),
    creator: LAUNCHER, launchParamsHash: HASH, nonce: '1',
    blockNumber: '10', transactionHash: HASH,
  };
  assert.throws(
    () => decodeTokenListResponse(
      {
        chainId: 97, permitAddress: LAUNCHER,
        tokens: [entry, , entry], count: 3, nextAfter: null,
      },
      { chainId: 97, permitAddress: LAUNCHER, after: 0, limit: 500 }),
    /tokens\[1\] malformed/);
});

test('pass 33: params hash recomputed; issuance shapes mirrored locally', () => {
  const now = 1893456000;
  const body = buildPermitRequest({
    launcher: LAUNCHER, name: 'Quantum Cat', symbol: 'QCAT',
    totalSupply: 1000n, metadataHash: HASH,
  });
  const good = {
    permit: {
      launcher: LAUNCHER, launchParamsHash: paramsHashFor(body),
      nonce: '7', expiry: now + 3600,
    },
    params: { ...body },
    signature: '0x' + '5a'.repeat(PERMIT_SIGNATURE_BYTES),
    logSeq: 1,
  };
  assert.equal(decodePermitIssueResponse(good, body, now).logSeq, 1);
  // A params hash that does not match the params is a
  // guaranteed-revert permit; refuse before simulation.
  assert.throws(() => decodePermitIssueResponse(
    { ...good, permit: { ...good.permit, launchParamsHash: HASH } }, body, now),
    /launchParamsHash does not match/);
  assert.throws(() => decodePermitIssueResponse({ ...good, logSeq: 0 }, body, now));
  assert.throws(() => decodePermitIssueResponse(good, null, now),
    (err) => err.code === 'invalid_permit_response');

  // Zero launcher / lone surrogates refused in the page, matching
  // the signer, instead of after the API round-trip.
  assert.throws(() => buildPermitRequest({
    launcher: '0x' + '00'.repeat(20), name: 'Cat', symbol: 'CAT',
    totalSupply: 1000n, metadataHash: HASH,
  }));
  assert.throws(() => buildPermitRequest({
    launcher: LAUNCHER, name: 'Cat\ud800', symbol: 'CAT',
    totalSupply: 1000n, metadataHash: HASH,
  }));
  assert.throws(() => deriveMetadataHash({
    launcher: LAUNCHER, name: 'Cat', symbol: 'C\udc00T', totalSupply: 1000n,
  }));

  // Encoder: supply cap + invisible/lone-surrogate names.
  const pk = new Uint8Array(AUTHORITY_PK_BYTES);
  const sig = new Uint8Array(PERMIT_SIGNATURE_BYTES);
  const launch = (params) => () => encodeLaunch({
    authorityPk: pk, params,
    permit: { launcher: LAUNCHER, launchParamsHash: HASH, nonce: 1n, expiry: 2000000000n },
    signature: sig,
  });
  const base = { name: 'Cat', symbol: 'CAT', totalSupply: 1000n, creator: LAUNCHER, metadataHash: HASH };
  assert.throws(launch({ ...base, totalSupply: 10n ** 30n + 1n }));
  assert.throws(launch({ ...base, name: 'Cat\u202e' }));
  assert.throws(launch({ ...base, symbol: 'C\ud800T' }));
  assert.throws(() => encodeLaunch(null),
    (err) => err.code === 'invalid_bytes');

  // Hostile API message cannot reorder the page log line.
  assert.equal(
    formatApiError({ error: { code: 'rate_limited', message: 'wait\u202eEVIL\u0007now' } }),
    'rate_limited: wait EVIL now');

  // Zero wallet account, padded/zero token-list entries, null
  // takeover state all fail coded, not raw.
  assert.throws(() => validateWalletAccounts(['0x' + '00'.repeat(20)]));
  const entry = {
    name: 'Quantum Cat', symbol: 'QCAT', token: '0x' + '33'.repeat(20),
    creator: LAUNCHER, launchParamsHash: HASH, nonce: '1',
    blockNumber: '10', transactionHash: '0x' + 'ef'.repeat(32),
  };
  const list = (t) => () => decodeTokenListResponse(
    { chainId: 97, permitAddress: LAUNCHER, tokens: [t], count: 1, nextAfter: null },
    { chainId: 97, permitAddress: LAUNCHER });
  assert.throws(list({ ...entry, name: ' Quantum Cat ' }));
  assert.throws(list({ ...entry, token: '0x' + '00'.repeat(20) }));
  assert.throws(list({ ...entry, transactionHash: '0x' + '00'.repeat(32) }));
  assert.throws(() => validateTakeoverSnapshot(null),
    (err) => err.code === 'invalid_returndata');
  assert.throws(() => assertTakeoverAction('vote', null),
    (err) => err.code === 'invalid_takeover_state');
});


test('pass 39: takeover beneficiary inspection recognizes system contracts', () => {
  const bene = '0x' + '22'.repeat(20);
  const otherToken = '0x' + '33'.repeat(20);
  const zero = '0x' + '00'.repeat(20);
  // Encoders / decoder strictness.
  assert.equal(encodeDistributorOf(otherToken).slice(0, 10), SELECTORS.distributorOf);
  assert.equal(encodeCurveOf(otherToken).slice(0, 10), SELECTORS.curveOf);
  assert.equal(encodePairOf(otherToken).slice(0, 10), SELECTORS.pairOf);
  assert.equal(encodeAddressGetter('token'), SELECTORS.contractToken);
  assert.throws(() => encodeAddressGetter('owner'));
  assert.throws(() => encodeAddressGetter(null));
  const word = '0'.repeat(24) + bene.slice(2);
  assert.equal(decodeAddress('0x' + word), bene);
  assert.throws(() => decodeAddress('0x' + 'f'.repeat(64)));
  assert.throws(() => decodeAddress('0x1234'));

  const base = { beneficiary: bene, codePresent: true };
  // Known deployment / factory-config address blocks even as an EOA
  // (platform, LP burn recipient).
  let risk = classifyTakeoverBeneficiary({
    ...base, codePresent: false,
    knownSystemAddresses: [{ address: bene.toUpperCase().replace('0X', '0x'), label: 'the platform address' }],
  });
  assert.equal(risk.kind, 'system');
  assert.equal(risk.blocking, true);
  // Current beneficiary is a no-op redirect.
  risk = classifyTakeoverBeneficiary({ ...base, currentBeneficiary: bene });
  assert.match(risk.label, /current creator beneficiary/);
  // Another launched token: registry has a distributor for it.
  risk = classifyTakeoverBeneficiary({
    ...base, distributorForBeneficiary: '0x' + '44'.repeat(20),
  });
  assert.equal(risk.label, 'a launched token');
  // Other token's distributor / curve / pair: identified only when
  // the registry cross-check agrees with the contract's token().
  for (const [field, label] of [
    ['distributorForBeneficiaryToken', 'tax distributor'],
    ['curveForBeneficiaryToken', 'bonding curve'],
    ['pairForBeneficiaryToken', 'trading pair'],
  ]) {
    risk = classifyTakeoverBeneficiary({
      ...base, beneficiaryToken: otherToken, [field]: bene,
    });
    assert.equal(risk.blocking, true, field);
    assert.match(risk.label, new RegExp(label));
  }
  // A lookalike answering token() without registry agreement is an
  // unrecognized contract: warn, do not block (multisig-shaped).
  risk = classifyTakeoverBeneficiary({
    ...base, beneficiaryToken: otherToken,
    distributorForBeneficiaryToken: '0x' + '44'.repeat(20),
    curveForBeneficiaryToken: zero, pairForBeneficiaryToken: zero,
  });
  assert.equal(risk.kind, 'contract');
  assert.equal(risk.blocking, false);
  assert.match(risk.warning, /does not recognize/);
  // Pair identified via token0/token1 + pairOf agreement.
  risk = classifyTakeoverBeneficiary({
    ...base, pairTokens: [otherToken, '0x' + '55'.repeat(20)],
    pairForPairTokens: [bene, zero],
  });
  assert.equal(risk.blocking, true);
  assert.match(risk.label, /trading pair/);
  // Plain EOA: no warning. Malformed shapes fail coded.
  risk = classifyTakeoverBeneficiary({ beneficiary: bene, codePresent: false });
  assert.deepEqual({ ...risk }, {
    kind: 'eoa', label: 'an externally owned account', blocking: false, warning: null,
  });
  assert.throws(() => classifyTakeoverBeneficiary({ beneficiary: zero, codePresent: false }));
  assert.throws(() => classifyTakeoverBeneficiary({ beneficiary: bene }));
  assert.throws(() => classifyTakeoverBeneficiary({
    ...base, knownSystemAddresses: [{ address: bene, label: 'bad\u202elabel' }],
  }));
  assert.throws(() => classifyTakeoverBeneficiary({
    ...base, pairTokens: [otherToken], pairForPairTokens: [],
  }));

  // Page wiring: propose / vote-FOR / execute gate on the risk,
  // AGAINST and withdraw do not.
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  assert.match(app, /inspectTakeoverBeneficiary\(beneficiary, distributor\)/);
  assert.match(app, /if \(support\) assertBeneficiarySafe\(proposal\.beneficiaryRisk\)/);
  assert.match(app, /assertTakeoverAction\('execute', proposal\);\n  assertBeneficiarySafe/);
});

test('pass 41: supply floor and name/symbol byte caps mirror the contracts', () => {
  // Supply 1-2 can never launch (Launchpad floor 2, factory needs
  // >= 2 tokens for sale); the page must not apply for, accept, or
  // encode such a permit.
  for (const supply of [1n, 2n]) {
    assert.throws(() => buildPermitRequest({
      launcher: LAUNCHER, name: 'Cat', symbol: 'CAT',
      totalSupply: supply, metadataHash: HASH,
    }), /at least 3/);
    assert.throws(() => deriveMetadataHash({
      launcher: LAUNCHER, name: 'Cat', symbol: 'CAT', totalSupply: supply,
    }), /at least 3/);
  }
  const launch = (params) => encodeLaunch({
    authorityPk: new Uint8Array(AUTHORITY_PK_BYTES),
    signature: new Uint8Array(PERMIT_SIGNATURE_BYTES),
    params: { name: 'Cat', symbol: 'CAT', totalSupply: 1000n, creator: LAUNCHER, metadataHash: HASH, ...params },
    permit: { launcher: LAUNCHER, launchParamsHash: HASH, nonce: 1n, expiry: 9999999999n },
  });
  assert.throws(() => launch({ totalSupply: 2n }), /between 3 and/);
  assert.ok(launch({ totalSupply: 3n }).startsWith('0x'));
  // Byte caps, not just code-point caps: 100 emoji = 400 bytes.
  assert.throws(() => launch({ name: '🐱'.repeat(100) }), /1-256 bytes/);
  assert.throws(() => launch({ symbol: '🐱'.repeat(17) }), /1-64 bytes/);
  assert.ok(launch({ name: '🐱'.repeat(64) }).startsWith('0x')); // exactly 256 B
  // Padded names the signer never issues launch an unlistable token.
  assert.throws(() => launch({ name: ' Cat ' }), /without padding/);
  assert.throws(() => launch({ symbol: 'CAT ' }), /without padding/);
  // A permit response carrying an unlaunchable supply is refused
  // even when it matches the request and its hash is real.
  const body = {
    name: 'Cat', symbol: 'CAT', totalSupply: '2',
    creator: LAUNCHER, launcher: LAUNCHER, metadataHash: HASH,
  };
  // Pass 42: the signer's launchParamsHash now refuses supply 2
  // itself, so hand-compute the (real) hash a hostile/buggy API
  // could still present, to keep the decoder's own floor covered.
  const enc = (s) => new TextEncoder().encode(s);
  const word = (n) => hexToBytes('0x' + BigInt(n).toString(16).padStart(64, '0'));
  const rawHash = bytesToHex(keccak256(Uint8Array.from([
    ...keccak256(enc(body.name)), ...keccak256(enc(body.symbol)),
    ...word(2n), ...word(BigInt(LAUNCHER)), ...hexToBytes(HASH),
  ])));
  assert.throws(() => decodePermitIssueResponse({
    params: body,
    permit: {
      launcher: LAUNCHER, launchParamsHash: rawHash,
      nonce: '1', expiry: '9999999999',
    },
    signature: '0x' + 'ab'.repeat(PERMIT_SIGNATURE_BYTES),
    logSeq: 1,
  }, body, 1000), /launchable range/);
});

test('pass 41: fabricated quote, zero tx hash, sparse reasons, raw-throw shapes', () => {
  // effectiveIn 0 + full refund + tokens out is not a curve state.
  assert.throws(
    () => validateQuoteBuy({ effectiveIn: 0n, grossOut: 100n, netOut: 100n, refund: 10n }, 10n),
    /zero effective input/,
  );
  // Zero tx hash is not a sent transaction.
  assert.throws(() => validateTxHash('0x' + '00'.repeat(32)), /malformed tx hash/);
  assert.throws(
    () => validateTxReceipt(null, '0x' + '00'.repeat(32)),
    /expected tx hash malformed/,
  );
  // Wallet accounts: bounded, frozen copy.
  assert.throws(() => validateWalletAccounts(Array(101).fill(LAUNCHER)));
  const accounts = [LAUNCHER];
  const validated = validateWalletAccounts(accounts);
  assert.ok(Object.isFrozen(validated));
  accounts[0] = '0x' + '22'.repeat(20);
  assert.equal(validated[0], LAUNCHER);
  // Sparse reasons rendered a reason that was never sent.
  assert.equal(
    formatApiError({ error: { code: 'x_code', reasons: [, 'bad_name'] } }),
    'x_code',
  );
  // Error paths must not throw raw on hostile shapes.
  assert.throws(() => parseUnits(Object.create(null)), /not a decimal amount/);
  assert.throws(
    () => parseUnits({ toString() { throw new Error('boom'); } }),
    /not a decimal amount/,
  );
  const body = {
    name: 'Cat', symbol: 'CAT', totalSupply: '1000',
    creator: LAUNCHER, launcher: LAUNCHER, metadataHash: HASH,
  };
  assert.throws(() => decodePermitIssueResponse({
    params: body,
    permit: {
      launcher: LAUNCHER, launchParamsHash: paramsHashFor(body),
      nonce: '1', expiry: '9999999999',
    },
    signature: '0x' + 'ab'.repeat(PERMIT_SIGNATURE_BYTES),
    logSeq: 1,
  }, { ...body, metadataHash: Object.create(null) }, 1000), /metadataHash does not match/);
  // Selector typos hash a different signature silently no more.
  assert.throws(() => selector(' transfer(address,uint256)'));
  assert.throws(() => selector('transfer(address,uint256)\ud800'));
  assert.throws(() => selector('transfer'));
  assert.equal(selector('transfer(address,uint256)'), '0xa9059cbb');
  // Above-uint256 amounts/votes refuse instead of computing.
  assert.throws(() => applySlippageBps(2n ** 256n, 0));
  assert.throws(() => takeoverBarMet(2n ** 256n, 0n, 1n));
  // Nonexistent proposal zero tuple fails in the decoder.
  assert.throws(
    () => decodeTakeoverProposal('0x' + '00'.repeat(32 * 9)),
    /zero field/,
  );
  // Beneficiary classification: zero known-system entry and zero
  // current beneficiary fail closed instead of silently missing.
  const bene = '0x' + '33'.repeat(20);
  assert.throws(() => classifyTakeoverBeneficiary({
    beneficiary: bene, codePresent: false,
    knownSystemAddresses: [{ address: '0x' + '00'.repeat(20), label: 'x' }],
  }), /must not be zero/);
  assert.throws(() => classifyTakeoverBeneficiary({
    beneficiary: bene, codePresent: false,
    knownSystemAddresses: [{ address: bene, label: 'bad\ud800label' }],
  }), /label malformed/);
  assert.throws(() => classifyTakeoverBeneficiary({
    beneficiary: bene, codePresent: false,
    currentBeneficiary: '0x' + '00'.repeat(20),
  }), /currentBeneficiary must not be the zero/);
});
