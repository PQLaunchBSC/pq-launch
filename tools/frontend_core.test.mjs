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
  collectLatestTokenPages,
  isWalletUserRejection,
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
  assertTakeoverFieldsMatchSnapshot,
  isOptionalProbeRevert,
  hasValidAddressChecksum,
  encodeBalanceOf,
  validateQuoteBuyAgainstReserves,
  validateQuoteSellAgainstReserves,
  encodeCurveUintGetter,
  quoteDeviationBps,
  assertQuoteWithinDeviation,
  assertQuoteBlockFresh,
  parseHexQuantity,
  parseBlockTag,
  decodeOptionalAddress,
  chainSystemAddressLabel,
  PERMIT_MAX_REMAINING_SECONDS,
  encodeIsLaunchedToken,
  encodeTokenOf,
  decodeAbiString,
  verifyTokenListOnChain,
  TOKEN_LIST_VERIFY_CAP,
  pendingTxBlock,
  verifyConfigWiring,
  EXPECTED_FACTORY_ECONOMICS,
  EXPECTED_PANCAKE_WIRING,
  wrapSendError,
  deriveCreateAddress,
  verifierKernelAddresses,
  decodeBytes32,
  encodeFactoryUintGetter,
  permitRecoveryTypedData,
  permitRecoveryDigest,
  apiErrorCode,
  sanitizeLogText,
  pendingTxStorageKey,
  serializePendingTxRecord,
  parseStoredPendingTx,
  deploymentSystemAddresses,
  creatorCollisionLabel,
} from './frontend_core.mjs';
import { keccak256, bytesToHex, hexToBytes } from './keccak.mjs';
import { launchParamsHash } from './permit_signer.mjs';
import {
  permitOwnershipTypedData,
  permitOwnershipDigest,
} from './permit_ownership.mjs';
import { CONFIG } from '../web/config.mjs';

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
  const params = {
    name: 'Test Token',
    symbol: 'TT',
    totalSupply: 1_000_000n * 10n ** 18n,
    creator: LAUNCHER,
    metadataHash: HASH,
  };
  // Pass 52: the encoder recomputes the params hash, so the
  // fixture permit must carry the real one.
  const paramsHash = paramsHashFor({ ...params, launcher: LAUNCHER });
  const calldata = hexToBytes(
    encodeLaunch({
      authorityPk: pk,
      params,
      permit: { launcher: LAUNCHER, launchParamsHash: paramsHash, nonce: 7n, expiry: 1893456000n },
      signature: sig,
    }),
  );
  assert.equal(bytesToHex(calldata.slice(0, 4)), SELECTORS.launch);
  const args = calldata.slice(4);
  const offPk = Number(wordAt(args, 0));
  const offParams = Number(wordAt(args, 32));
  // Permit tuple inline in the head, not behind an offset.
  assert.equal(wordAt(args, 64), BigInt(LAUNCHER));
  assert.equal(bytesToHex(args.slice(96, 128)), paramsHash);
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
    params: { name: 'T', symbol: 'T', totalSupply: 10n ** 21n, creator: LAUNCHER, metadataHash: HASH },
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
  assert.equal(encodeBuy(1n).length, 2 + 8 + 64);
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
    // Pass 54: not 0x...000i — those are precompile/system
    // addresses the decoder now refuses as listed tokens.
    token: '0x' + 'ab'.repeat(19) + String(i).padStart(2, '0'),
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
  const base = { launcher: LAUNCHER, name: 'Quantum Cat', symbol: 'QCAT', totalSupply: 10n ** 21n };
  const h = deriveMetadataHash(base);
  assert.match(h, /^0x[0-9a-f]{64}$/);
  assert.notEqual(h, '0x' + '00'.repeat(32));
  assert.equal(deriveMetadataHash(base), h);
  assert.notEqual(deriveMetadataHash({ ...base, name: 'Other' }), h);
  assert.notEqual(deriveMetadataHash({ ...base, totalSupply: 10n ** 21n + 1n }), h);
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
  assert.match(app, /validateTakeoverSnapshot\(\s*\{ proposal, status, needed, locked, blockTimestamp \}\)/);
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

test('pass 23/56: decoder numeric widths capped; nonce 0 listed', () => {
  const permitAddress = '0x' + '99'.repeat(20);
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
  // Pass 56 (reversing pass 54's nonce half, restoring pass
  // 23/41): nonce 0 is a real on-chain state the index/API keep
  // listed; refusing it poisoned the whole listing. Block 0
  // stays fabricated.
  assert.equal(list({ ...token, nonce: '0' })().tokens[0].nonce, '0');
  assert.throws(list({ ...token, blockNumber: '0' }), /blockNumber malformed/);

  const now = 1893456000;
  const body = buildPermitRequest({
    launcher: LAUNCHER, name: 'Quantum Cat', symbol: 'QCAT',
    totalSupply: 10n ** 21n, metadataHash: HASH,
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
  // Pass 52: zero-padded status quantities are accepted.
  assert.equal(validateTxReceipt(
    { transactionHash: HASH, status: '0x01' }, HASH), 'success');
  assert.throws(() => validateTxReceipt(
    { transactionHash: HASH, status: '0x10' }, HASH));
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
  // Audit fix: send failures are tagged via wrapSendError, never
  // by mutating the wallet's error object.
  assert.match(app, /throw wrapSendError\(e\);/);
  assert.doesNotMatch(app, /e\.txMayHaveBeenSent = true/);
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
  const base = { launcher: LAUNCHER, name: 'Quantum Cat', symbol: 'QCAT', totalSupply: 10n ** 21n };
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
    totalSupply: 10n ** 21n, metadataHash: HASH,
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
    totalSupply: 10n ** 21n, metadataHash: HASH,
  }));
  assert.throws(() => buildPermitRequest({
    launcher: LAUNCHER, name: 'Cat\ud800', symbol: 'CAT',
    totalSupply: 10n ** 21n, metadataHash: HASH,
  }));
  assert.throws(() => deriveMetadataHash({
    launcher: LAUNCHER, name: 'Cat', symbol: 'C\udc00T', totalSupply: 10n ** 21n,
  }));

  // Encoder: supply cap + invisible/lone-surrogate names.
  const pk = new Uint8Array(AUTHORITY_PK_BYTES);
  const sig = new Uint8Array(PERMIT_SIGNATURE_BYTES);
  const launch = (params) => () => encodeLaunch({
    authorityPk: pk, params,
    permit: { launcher: LAUNCHER, launchParamsHash: HASH, nonce: 1n, expiry: 2000000000n },
    signature: sig,
  });
  const base = { name: 'Cat', symbol: 'CAT', totalSupply: 10n ** 21n, creator: LAUNCHER, metadataHash: HASH };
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
  assert.match(app, /inspectTakeoverBeneficiary\(\s*beneficiary, distributor, blockTag\)/);
  assert.match(app, /if \(support\) assertBeneficiarySafe\(proposal\.beneficiaryRisk\)/);
  assert.match(app, /assertTakeoverAction\('execute', proposal\);\n  assertBeneficiarySafe/);
});

test('pass 41/54: supply floor and name/symbol byte caps mirror the contracts', () => {
  // Pass 54: floor is 1e21 (1000 whole tokens), matching
  // Launchpad/TokenFactory MIN_TOTAL_SUPPLY; below it the page must
  // not apply for, accept, or encode such a permit.
  for (const supply of [1n, 2n, 10n ** 21n - 1n]) {
    assert.throws(() => buildPermitRequest({
      launcher: LAUNCHER, name: 'Cat', symbol: 'CAT',
      totalSupply: supply, metadataHash: HASH,
    }), /at least 1e21/);
    assert.throws(() => deriveMetadataHash({
      launcher: LAUNCHER, name: 'Cat', symbol: 'CAT', totalSupply: supply,
    }), /at least 1e21/);
  }
  // Exactly at the floor is accepted.
  assert.equal(buildPermitRequest({
    launcher: LAUNCHER, name: 'Cat', symbol: 'CAT',
    totalSupply: 10n ** 21n, metadataHash: HASH,
  }).totalSupply, (10n ** 21n).toString());
  const launch = (params) => {
    const merged = { name: 'Cat', symbol: 'CAT', totalSupply: 10n ** 21n, creator: LAUNCHER, metadataHash: HASH, ...params };
    // Pass 52: encoder recomputes the hash; invalid-param cases
    // throw before that check, so a fallback hash is fine there.
    let hash = HASH;
    try { hash = paramsHashFor({ ...merged, launcher: LAUNCHER }); } catch { /* invalid params */ }
    return encodeLaunch({
      authorityPk: new Uint8Array(AUTHORITY_PK_BYTES),
      signature: new Uint8Array(PERMIT_SIGNATURE_BYTES),
      params: merged,
      permit: { launcher: LAUNCHER, launchParamsHash: hash, nonce: 1n, expiry: 9999999999n },
    });
  };
  assert.throws(() => launch({ totalSupply: 10n ** 21n - 1n }), /between 1e21 and/);
  assert.ok(launch({ totalSupply: 10n ** 21n }).startsWith('0x'));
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
    name: 'Cat', symbol: 'CAT', totalSupply: (10n ** 21n - 1n).toString(),
    creator: LAUNCHER, launcher: LAUNCHER, metadataHash: HASH,
  };
  // Pass 42: the signer's launchParamsHash refuses sub-floor supply
  // itself, so hand-compute the (real) hash a hostile/buggy API
  // could still present, to keep the decoder's own floor covered.
  const enc = (s) => new TextEncoder().encode(s);
  const word = (n) => hexToBytes('0x' + BigInt(n).toString(16).padStart(64, '0'));
  const rawHash = bytesToHex(keccak256(Uint8Array.from([
    ...keccak256(enc(body.name)), ...keccak256(enc(body.symbol)),
    ...word(10n ** 21n - 1n), ...word(BigInt(LAUNCHER)), ...hexToBytes(HASH),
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
    name: 'Cat', symbol: 'CAT', totalSupply: (10n ** 21n).toString(),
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

test('pass 51: takeover action must match the displayed snapshot', () => {
  const token = '0x' + '33'.repeat(20);
  const snapshot = { id: 7n, token };
  // Exact match, padded id, empty token field, and case-insensitive
  // token all act on the reviewed proposal.
  assert.equal(
    assertTakeoverFieldsMatchSnapshot(snapshot, { idText: '7', tokenText: token }),
    snapshot,
  );
  assertTakeoverFieldsMatchSnapshot(snapshot, { idText: ' 007 ', tokenText: '' });
  assertTakeoverFieldsMatchSnapshot(snapshot, {
    idText: '7', tokenText: token.toUpperCase().replace('0X', '0x'),
  });
  // No snapshot: voting without loading first is refused.
  assert.throws(
    () => assertTakeoverFieldsMatchSnapshot(null, { idText: '7', tokenText: token }),
    /no takeover proposal loaded/,
  );
  assert.throws(
    () => assertTakeoverFieldsMatchSnapshot(undefined, { idText: '7', tokenText: token }),
    /no takeover proposal loaded/,
  );
  // Edited id box / token field retargets the reload: refuse.
  assert.throws(
    () => assertTakeoverFieldsMatchSnapshot(snapshot, { idText: '8', tokenText: token }),
    /id field no longer matches/,
  );
  assert.throws(
    () => assertTakeoverFieldsMatchSnapshot(snapshot, {
      idText: '7', tokenText: '0x' + '44'.repeat(20),
    }),
    /token field no longer matches/,
  );
  // Cleared / garbage id cannot match either.
  for (const idText of ['', 'abc', '7.0', '-7']) {
    assert.throws(
      () => assertTakeoverFieldsMatchSnapshot(snapshot, { idText, tokenText: token }),
      /id field no longer matches/,
      idText,
    );
  }
});

test('pass 51: optional beneficiary probe degrades only on revert', () => {
  // Genuine reverts: EIP-1193 code 3, or a revert message.
  assert.equal(isOptionalProbeRevert({ code: 3 }), true);
  assert.equal(isOptionalProbeRevert({ code: 3, message: 'execution reverted' }), true);
  assert.equal(isOptionalProbeRevert(new Error('execution reverted')), true);
  // Pass 52: anchored match — a bare 'Revert:' prefix or a
  // transport error mentioning revert data no longer degrades.
  assert.equal(isOptionalProbeRevert({ message: 'Revert: no such function' }), false);
  assert.equal(isOptionalProbeRevert(
    { code: -32603, message: 'internal error: revert data unavailable' }), false);
  // Everything else must propagate, not classify as "getter absent".
  assert.equal(isOptionalProbeRevert(new Error('wallet RPC eth_call timed out after 30s')), false);
  assert.equal(isOptionalProbeRevert({ code: -32603, message: 'internal error' }), false);
  assert.equal(isOptionalProbeRevert({ code: 4001, message: 'user rejected the request' }), false);
  assert.equal(isOptionalProbeRevert({ code: '3', message: 'execution failed' }), false);
  assert.equal(isOptionalProbeRevert(null), false);
  assert.equal(isOptionalProbeRevert(undefined), false);
  assert.equal(isOptionalProbeRevert('execution reverted'), false);
  assert.equal(isOptionalProbeRevert({}), false);
  // Message scan is bounded: a revert mention past the cap is not
  // evidence (and an unbounded scan of a hostile message is refused).
  assert.equal(
    isOptionalProbeRevert({ message: 'x'.repeat(600) + 'revert' }), false);
});

test('pass 51: mixed-case addresses must carry a valid EIP-55 checksum', () => {
  // EIP-55 reference vector, its all-lower / all-upper spellings,
  // and a one-letter case flip (still mixed, checksum now wrong).
  const checksummed = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  const badChecksum = '0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  assert.equal(hasValidAddressChecksum(checksummed), true);
  assert.equal(hasValidAddressChecksum(checksummed.toLowerCase()), true);
  assert.equal(
    hasValidAddressChecksum('0x' + checksummed.slice(2).toUpperCase()), true);
  assert.equal(hasValidAddressChecksum(badChecksum), false);
  assert.equal(hasValidAddressChecksum('0x123'), false);
  assert.equal(hasValidAddressChecksum(null), false);
  // Encoders refuse the typo'd address instead of encoding it;
  // valid checksummed and plain lowercase still encode.
  assert.throws(() => encodeBalanceOf(badChecksum), /invalid EIP-55 checksum/);
  assert.throws(() => encodeApprove(badChecksum, 1n), /invalid EIP-55 checksum/);
  assert.ok(encodeBalanceOf(checksummed).startsWith('0x70a08231'));
  assert.ok(encodeBalanceOf(checksummed.toLowerCase()).startsWith('0x70a08231'));
});

test('pass 51: page wires snapshot guard, probe fail-closed, min-out log', () => {
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  // Guard runs before the reload in all three actions (the reload
  // writes the id back into the field, erasing a mismatch).
  for (const fn of ['takeoverVote', 'takeoverWithdraw', 'takeoverExecute']) {
    const body = app.slice(app.indexOf(`async function ${fn}(`));
    assert.ok(
      body.indexOf('assertTakeoverSnapshotCurrent()') <
        body.indexOf('await takeoverLoad()'),
      fn,
    );
  }
  // "Use for takeover" clears the stale snapshot/display.
  assert.match(app, /takeoverProposal = null;\s*\$\('takeoverId'\)\.value = '';/);
  assert.match(app, /\$\('takeoverInfo'\)\.textContent = '';/);
  // Optional probe: only reverts degrade; decode is outside the try.
  const probe = app.slice(
    app.indexOf('async function optionalAddress'),
    app.indexOf('async function inspectTakeoverBeneficiary'),
  );
  assert.match(probe, /if \(isOptionalProbeRevert\(e\)\) return null;/);
  assert.ok(probe.indexOf('return decodeOptionalAddress(raw);') >
    probe.indexOf('throw e;'));
  // Min-out is logged after computing it, before simulate.
  const buyBody = app.slice(
    app.indexOf('async function buy()'), app.indexOf('async function quoteSell()'));
  assert.ok(buyBody.indexOf('min-out (slippage floor)') >= 0 &&
    buyBody.indexOf('min-out (slippage floor)') <
    buyBody.indexOf('await simulate'));
  const sellBody = app.slice(
    app.indexOf('async function sell()'), app.indexOf('let issuedPermitCache'));
  assert.ok(sellBody.indexOf('min-out (slippage floor)') >= 0 &&
    sellBody.indexOf('min-out (slippage floor)') <
    sellBody.indexOf('await simulate(CONFIG.demoCurve, data)'));
});

test('pass 52: quotes recomputed against same-block curve reserves', () => {
  // Selectors pinned against cast sig.
  assert.equal(SELECTORS.curveReserveBnb, '0xaed24cd3');
  assert.equal(SELECTORS.curveReserveToken, '0xf4325d67');
  assert.equal(SELECTORS.curveRealBnb, '0x8035e6be');
  assert.equal(SELECTORS.curveGraduationThreshold, '0x8b0bc501');
  assert.equal(encodeCurveUintGetter('reserveToken'), '0xf4325d67');
  assert.throws(() => encodeCurveUintGetter('owner'), /unknown curve getter/);
  assert.throws(() => encodeCurveUintGetter('__proto__'), /unknown curve getter/);

  const reserves = {
    reserveBnb: 5000n, reserveToken: 850000n,
    realBnb: 1000n, graduationThreshold: 16000n,
  };
  // Honest buy: gross = 850000*100/5100 = 16666, 1% tax -> 16500.
  validateQuoteBuyAgainstReserves(
    { effectiveIn: 100n, grossOut: 16666n, netOut: 16500n, refund: 0n },
    100n, reserves);
  // Internally consistent but invented outputs (pass 51 residual):
  // shrunk net-out defeats slippage, inflated gross exceeds curve.
  assert.throws(() => validateQuoteBuyAgainstReserves(
    { effectiveIn: 100n, grossOut: 1666n, netOut: 1650n, refund: 0n },
    100n, reserves), /does not match curve reserves/);
  assert.throws(() => validateQuoteBuyAgainstReserves(
    { effectiveIn: 100n, grossOut: 900000n, netOut: 891000n, refund: 0n },
    100n, reserves), /does not match curve reserves/);
  // Graduation cap: only 50 of 100 BNB effective, rest refunded.
  const nearGrad = { ...reserves, realBnb: 15950n };
  validateQuoteBuyAgainstReserves(
    { effectiveIn: 50n, grossOut: 8415n, netOut: 8331n, refund: 50n },
    100n, nearGrad);
  assert.throws(() => validateQuoteBuyAgainstReserves(
    { effectiveIn: 100n, grossOut: 16666n, netOut: 16500n, refund: 0n },
    100n, nearGrad), /graduation headroom/);
  // Graduated / zero reserves cannot accompany a live quote.
  assert.throws(() => validateQuoteBuyAgainstReserves(
    { effectiveIn: 100n, grossOut: 16666n, netOut: 16500n, refund: 0n },
    100n, { ...reserves, realBnb: 16000n }), /already graduated/);
  assert.throws(() => validateQuoteBuyAgainstReserves(
    { effectiveIn: 100n, grossOut: 16666n, netOut: 16500n, refund: 0n },
    100n, { ...reserves, reserveToken: 0n }), /zero curve reserve/);
  assert.throws(() => validateQuoteBuyAgainstReserves(
    { effectiveIn: 100n, grossOut: 16666n, netOut: 16500n, refund: 0n },
    100n, null), /quote missing/);

  // Honest sell: bnb = 5000*9900/859900 = 57.
  validateQuoteSellAgainstReserves(
    { netIn: 9900n, bnbOut: 57n }, 10000n, reserves);
  // Payout capped by real BNB held.
  validateQuoteSellAgainstReserves(
    { netIn: 9900n, bnbOut: 10n }, 10000n, { ...reserves, realBnb: 10n });
  assert.throws(() => validateQuoteSellAgainstReserves(
    { netIn: 9900n, bnbOut: 57n }, 10000n, { ...reserves, realBnb: 10n }),
    /does not match curve reserves/);
  assert.throws(() => validateQuoteSellAgainstReserves(
    { netIn: 9900n, bnbOut: 500n }, 10000n, reserves),
    /does not match curve reserves/);
});

test('pass 52: fresh-vs-displayed quote deviation gate', () => {
  assert.equal(quoteDeviationBps(10000n, 10000n), 0);
  assert.equal(quoteDeviationBps(10000n, 9900n), 100);
  assert.equal(quoteDeviationBps(10000n, 10100n), 100);
  // Rounded up: 1/3 is 3334 bps, never floored under a threshold.
  assert.equal(quoteDeviationBps(3n, 2n), 3334);
  assert.throws(() => quoteDeviationBps(0n, 1n), /positive bigint/);
  assert.throws(() => quoteDeviationBps(1n, 'x'), /positive bigint/);
  // Floor is 1% even at zero slippage; exactly at the limit passes.
  assert.equal(assertQuoteWithinDeviation(
    { displayedOut: 10000n, freshOut: 9900n, slippageBps: 0 }), 100);
  assert.throws(() => assertQuoteWithinDeviation(
    { displayedOut: 10000n, freshOut: 9899n, slippageBps: 0 }),
    (e) => e.code === 'quote_deviation' && /moved 1\.01%/.test(e.message));
  // Symmetric: a suddenly better quote also re-confirms.
  assert.throws(() => assertQuoteWithinDeviation(
    { displayedOut: 10000n, freshOut: 10200n, slippageBps: 100 }),
    /quote moved/);
  // The user's own wider slippage tolerance widens the gate.
  assert.equal(assertQuoteWithinDeviation(
    { displayedOut: 10000n, freshOut: 9600n, slippageBps: 500 }), 400);
  assert.throws(() => assertQuoteWithinDeviation(
    { displayedOut: 10000n, freshOut: 9600n, slippageBps: -1 }),
    /slippage bps out of range/);
  assert.throws(() => assertQuoteWithinDeviation(), /slippage bps/);
});

test('pass 52: block tag parsing + page snapshot wiring', () => {
  assert.equal(parseBlockTag('0x2a'), '0x2a');
  assert.equal(parseBlockTag('0x002A'), '0x2a');
  assert.throws(() => parseBlockTag('latest'), /not a hex quantity/);
  assert.throws(() => parseBlockTag('0x0'), /out of range/);
  assert.throws(() => parseBlockTag('0x' + 'f'.repeat(17)), /not a hex quantity/);
  assert.throws(() => parseBlockTag(42), /not a hex quantity/);

  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  // Quote + all four reserve reads share one block tag.
  const snap = app.slice(
    app.indexOf('async function curveSnapshot'),
    app.indexOf('// Deviation gate shared'));
  // Pass 54: pinning lives in pinnedHead (shared with takeover);
  // curveSnapshot still reads quote + 4 reserves at that one tag.
  assert.match(app, /async function pinnedHead\(\) \{[^}]*parseBlockTag\(await rpcRead\('eth_blockNumber'/s);
  assert.match(snap, /const \{ blockTag \} = await pinnedHead\(\);/);
  assert.equal((snap.match(/, blockTag\)/g) || []).length, 5);
  // Buy/sell quote fresh WITHOUT recording displayed, gate before
  // min-out (buy) and before approve (sell); Quote buttons record.
  const buyBody = app.slice(
    app.indexOf('async function buy()'), app.indexOf('async function quoteSell'));
  assert.match(buyBody, /quoteBuy\(false\)/);
  assert.ok(buyBody.indexOf('assertDisplayedQuoteFresh') <
    buyBody.indexOf('slippageMinOut'));
  const sellBody = app.slice(
    app.indexOf('async function sell()'), app.indexOf('let issuedPermitCache'));
  assert.match(sellBody, /quoteSell\(false\)/);
  assert.ok(sellBody.indexOf('assertDisplayedQuoteFresh') <
    sellBody.indexOf('encodeApprove'));
  assert.match(app, /\['quoteBuy', quoteBuy\]/);
  assert.match(app, /async function quoteBuy\(recordDisplayed = true\)/);
  // Connect clears the previous account's displayed quotes.
  const connectBody = app.slice(
    app.indexOf('async function connect()'),
    app.indexOf('async function quoteBuy'));
  assert.match(connectBody, /displayedBuyQuote = null;\s*displayedSellQuote = null;/);
});

test('pass 52: token-list name/symbol byte caps mirror the contract', () => {
  const permitAddress = '0x' + '11'.repeat(20);
  const token = {
    name: 'Quantum Cat', symbol: 'QCAT', token: '0x' + '33'.repeat(20),
    creator: '0x' + '22'.repeat(20), launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1', blockNumber: '12345', transactionHash: '0x' + 'ef'.repeat(32),
  };
  const list = (t) => () => decodeTokenListResponse(
    { chainId: 97, permitAddress, tokens: [t], count: 1, nextAfter: null },
    { chainId: 97, permitAddress });
  // 100 emoji = 100 code points (inside the old cap) but 400 bytes:
  // the contract could never have launched it.
  assert.throws(list({ ...token, name: '🐱'.repeat(100) }), /name malformed/);
  assert.throws(list({ ...token, symbol: '🐱'.repeat(17) }), /symbol malformed/);
  // Exactly at the byte caps still lists.
  assert.doesNotThrow(list({ ...token, name: '🐱'.repeat(64) }));
  assert.doesNotThrow(list({ ...token, symbol: '🐱'.repeat(16) }));
});

test('pass 52: EOA beneficiary probes, chain system addresses, encoder guards', () => {
  // EOA eth_call answer: success + empty returndata, not a revert.
  assert.equal(decodeOptionalAddress('0x'), null);
  assert.equal(
    decodeOptionalAddress('0x' + '0'.repeat(24) + '11'.repeat(20)),
    '0x' + '11'.repeat(20));
  assert.throws(() => decodeOptionalAddress('0x1234'), /expected 32 bytes/);
  assert.throws(() => decodeOptionalAddress(null));
  // Chain system set blocks in classify itself, even codeless.
  for (const a of ['0x0000000000000000000000000000000000000001',
                   '0x000000000000000000000000000000000000000a',
                   '0x0000000000000000000000000000000000000071',
                   '0x0000000000000000000000000000000000001000',
                   '0x0000000000000000000000000000000000001004',
                   '0x0000000000000000000000000000000000001008',
                   '0x0000000000000000000000000000000000002000']) {
    assert.ok(chainSystemAddressLabel(a), a);
    const risk = classifyTakeoverBeneficiary({
      beneficiary: a, knownSystemAddresses: [], codePresent: false });
    assert.equal(risk.blocking, true, a);
    assert.equal(risk.kind, 'system', a);
  }
  for (const a of ['0x000000000000000000000000000000000000000b',
                   '0x0000000000000000000000000000000000001009',
                   LAUNCHER, 'junk', null]) {
    assert.equal(chainSystemAddressLabel(a), null, String(a));
  }
  // A normal EOA beneficiary classifies non-blocking (the path
  // the empty-returndata bug made unreachable in the page).
  const eoa = classifyTakeoverBeneficiary({
    beneficiary: LAUNCHER, knownSystemAddresses: [], codePresent: false });
  assert.deepEqual([eoa.kind, eoa.blocking], ['eoa', false]);
  // f1600Helper getter selector pinned against cast sig.
  assert.equal(SELECTORS.verifierF1600Helper, '0xac7e2e2d');
  assert.equal(encodeAddressGetter('f1600Helper'), '0xac7e2e2d');
  // Zero min-out encoders refuse.
  assert.throws(() => encodeBuy(0n), /min-out must be positive/);
  assert.throws(() => encodeSell(1n, 0n), /min-out must be positive/);
  // Proposal id above uint256 refused in the parser.
  assert.throws(() => parseProposalId('9'.repeat(78)), /exceeds uint256/);
  assert.equal(parseProposalId(((1n << 256n) - 1n).toString()), (1n << 256n) - 1n);
});

test('pass 52: permit expiry cap, token-list identity duplicates', () => {
  const now = 1893456000;
  const body = buildPermitRequest({
    launcher: LAUNCHER, name: 'Quantum Cat', symbol: 'QCAT',
    totalSupply: 10n ** 21n, metadataHash: HASH,
  });
  const issue = (expiry) => () => decodePermitIssueResponse({
    params: { ...body },
    permit: {
      launcher: LAUNCHER, launchParamsHash: paramsHashFor(body),
      nonce: '7', expiry,
    },
    signature: '0x' + '5a'.repeat(PERMIT_SIGNATURE_BYTES),
    logSeq: 1,
  }, body, now);
  assert.doesNotThrow(issue(now + 24 * 3600));
  assert.doesNotThrow(issue(now + PERMIT_MAX_REMAINING_SECONDS));
  assert.throws(issue(now + PERMIT_MAX_REMAINING_SECONDS + 1),
    /did not come from it/);
  assert.throws(issue(now + 10 * 365 * 24 * 3600), /did not come from it/);

  const permitAddress = '0x' + '99'.repeat(20);
  const entry = (over) => ({
    name: 'Quantum Cat', symbol: 'QCAT', token: '0x' + '33'.repeat(20),
    creator: LAUNCHER, launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1', blockNumber: '10', transactionHash: '0x' + 'ef'.repeat(32),
    ...over,
  });
  const list = (tokens) => () => decodeTokenListResponse(
    { chainId: 97, permitAddress, tokens, count: tokens.length, nextAfter: null },
    { chainId: 97, permitAddress });
  // Duplicate identity (case-folded) with distinct token/hash.
  assert.throws(list([entry({}), entry({
    name: 'quantum cat', token: '0x' + '44'.repeat(20),
    launchParamsHash: '0x' + 'ab'.repeat(32),
  })]), /duplicate/);
  // Token/creator equal to the permit contract is not index output.
  assert.throws(list([entry({ token: permitAddress })]), /system address/);
  assert.throws(list([entry({ creator: permitAddress })]), /system address/);
  assert.doesNotThrow(list([entry({})]));
});

test('pass 52: page wiring for beneficiary short-circuit, registry bind, summaries', () => {
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const inspect = app.slice(
    app.indexOf('async function inspectTakeoverBeneficiary'),
    app.indexOf('function showBeneficiaryRisk'));
  assert.ok(inspect.indexOf('chainSystemAddressLabel(beneficiary)') <
    inspect.indexOf("rpcRead('eth_getCode'"));
  assert.match(app, /return decodeOptionalAddress\(raw\);/);
  assert.match(app, /cache: 'no-store'/);
  const load = app.slice(
    app.indexOf('async function takeoverLoad'),
    app.indexOf('function assertTakeoverSnapshotCurrent'));
  assert.match(load, /registeredDistributor/);
  assert.match(load, /does not match the factory registry/);
  const vote = app.slice(
    app.indexOf('async function takeoverVote'),
    app.indexOf('async function takeoverWithdraw'));
  assert.ok(vote.indexOf('lock ${formatUnits(amount)}') <
    vote.indexOf('await simulate(CONFIG.revenueTakeover, data)'));
  assert.match(app, /launch "\$\{issued\.params\.name\}"/);
});

test('pass 53: quote block freshness, hex quantity, never-used beneficiary, C1 strip', () => {
  const nowMs = 1_800_000_000_000;
  const block = (sec) => ({ timestamp: '0x' + sec.toString(16) });
  assert.equal(assertQuoteBlockFresh(block(1_800_000_000), nowMs), nowMs);
  assert.throws(() => assertQuoteBlockFresh(block(1_800_000_000 - 121), nowMs), /stale/);
  assert.throws(() => assertQuoteBlockFresh(block(1_800_000_000 + 61), nowMs), /future/);
  assert.throws(() => assertQuoteBlockFresh(null, nowMs), /malformed/);
  assert.throws(() => assertQuoteBlockFresh({ timestamp: 'soon' }, nowMs), /malformed/);
  assert.equal(parseHexQuantity('0x0'), 0n);
  assert.equal(parseHexQuantity('0x2a'), 42n);
  assert.throws(() => parseHexQuantity('42'), /hex quantity/);
  assert.throws(() => parseHexQuantity('0x' + 'f'.repeat(20)), /hex quantity/);
  const bene = '0x' + '55'.repeat(20);
  const fresh = classifyTakeoverBeneficiary({
    beneficiary: bene, codePresent: false, beneficiaryNonce: 0n,
  });
  assert.equal(fresh.kind, 'eoa');
  assert.equal(fresh.blocking, false);
  assert.match(fresh.warning, /never sent a transaction/);
  const used = classifyTakeoverBeneficiary({
    beneficiary: bene, codePresent: false, beneficiaryNonce: 3n,
  });
  assert.equal(used.warning, null);
  assert.throws(
    () => classifyTakeoverBeneficiary({
      beneficiary: bene, codePresent: false, beneficiaryNonce: -1n,
    }),
    /beneficiaryNonce/);
  // C1 controls (U+0085 NEL etc.) stripped like C0.
  const formatted = formatApiError({
    error: { code: 'rate_limited', message: 'a\u0085b\u009fc' },
  });
  assert.ok(!/[\u0080-\u009f]/.test(formatted));
});

test('pass 54: takeover snapshot status tied to votingEnd at pinned block time', () => {
  const V = 1893456000n;
  const proposal = {
    token: '0x' + '44'.repeat(20),
    distributor: '0x' + '55'.repeat(20),
    beneficiary: '0x' + '66'.repeat(20),
    proposer: LAUNCHER,
    votingEnd: V,
    totalSupply: 1000n,
    forVotes: 350n,
    againstVotes: 100n,
    executed: false,
  };
  const at = (status, blockTimestamp, over = {}) => () =>
    validateTakeoverSnapshot({
      proposal, status, needed: 350n, locked: 10n, blockTimestamp, ...over,
    });
  // Bar met: Voting -> Timelock -> Executable -> Expired, with the
  // contract's exact boundaries (48h timelock, 14-day window).
  assert.doesNotThrow(at('Voting', V - 1n));
  assert.throws(at('Timelock', V - 1n), /disagrees with votingEnd/);
  assert.doesNotThrow(at('Timelock', V));
  assert.throws(at('Voting', V), /disagrees with votingEnd/);
  assert.doesNotThrow(at('Timelock', V + 48n * 3600n - 1n));
  assert.doesNotThrow(at('Executable', V + 48n * 3600n));
  assert.throws(at('Executable', V + 48n * 3600n - 1n), /disagrees/);
  assert.doesNotThrow(at('Executable', V + 48n * 3600n + 14n * 86400n));
  assert.doesNotThrow(at('Expired', V + 48n * 3600n + 14n * 86400n + 1n));
  assert.throws(at('Expired', V + 48n * 3600n), /disagrees/);
  // Bar not met: Failed once voting ends, never Timelock.
  const failed = { proposal: { ...proposal, forVotes: 100n }, locked: 0n };
  assert.doesNotThrow(at('Voting', V - 1n, failed));
  assert.doesNotThrow(at('Failed', V, failed));
  assert.throws(at('Failed', V - 1n, failed), /disagrees/);
  assert.throws(at('Timelock', V, failed), /inconsistent/);
  // Executed wins at any block time (contract checks it first).
  assert.doesNotThrow(at('Executed', V - 100n, {
    proposal: { ...proposal, executed: true },
  }));
  // Malformed pinned timestamp fails closed.
  for (const ts of [0n, -1n, 1n << 64n, '1893456000', null]) {
    assert.throws(at('Voting', ts), /blockTimestamp/, String(ts));
  }
});

test('pass 54: quote block number must match the pinned tag', () => {
  const nowMs = 1_800_000_000_000;
  const block = (number) => ({
    number, timestamp: '0x' + (1_800_000_000).toString(16),
  });
  assert.equal(assertQuoteBlockFresh(block('0x2a'), nowMs, '0x2a'), nowMs);
  assert.equal(assertQuoteBlockFresh(block('0x002A'), nowMs, '0x2a'), nowMs);
  assert.throws(
    () => assertQuoteBlockFresh(block('0x2b'), nowMs, '0x2a'),
    /does not match the pinned block tag/);
  assert.throws(
    () => assertQuoteBlockFresh({ timestamp: block('0x2a').timestamp }, nowMs, '0x2a'),
    /does not match/);
  assert.throws(
    () => assertQuoteBlockFresh(block('0x2a'), nowMs, 'latest'),
    /does not match/);
  // No tag given: legacy freshness-only check still works.
  assert.equal(assertQuoteBlockFresh(block('0x2a'), nowMs), nowMs);
});

test('pass 54: invisible name carriers + system-address token list entries refused', () => {
  const permitAddress = '0x' + '99'.repeat(20);
  const sys = '0x' + '77'.repeat(20);
  const entry = (over) => ({
    name: 'Quantum Cat', symbol: 'QCAT', token: '0x' + '33'.repeat(20),
    creator: LAUNCHER, launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1', blockNumber: '10', transactionHash: '0x' + 'ef'.repeat(32),
    ...over,
  });
  const list = (tokens, opts = {}) => () => decodeTokenListResponse(
    { chainId: 97, permitAddress, tokens, count: tokens.length, nextAfter: null },
    { chainId: 97, permitAddress, ...opts });
  // Tag chars, variation selectors, annotation anchors in name/symbol.
  for (const ch of ['\u{e0001}', '\u{e0061}', '\u{e007f}', '\ufe00',
    '\ufe0f', '\ufff9', '\ufffb']) {
    assert.throws(list([entry({ name: `Quantum${ch} Cat` })]), /name malformed/);
    assert.throws(list([entry({ symbol: `Q${ch}CAT` })]), /symbol malformed/);
    // Issuance side refuses them too (buildPermitRequest shares the set).
    assert.throws(() => buildPermitRequest({
      launcher: LAUNCHER, name: `Quantum${ch} Cat`, symbol: 'QCAT',
      totalSupply: 10n ** 21n, metadataHash: HASH,
    }));
  }
  // Known system addresses as token/creator (page passes CONFIG set).
  assert.throws(list([entry({ token: sys })], { systemAddresses: [sys] }),
    /system address/);
  assert.throws(list([entry({ creator: sys })], { systemAddresses: [sys] }),
    /system address/);
  assert.doesNotThrow(list([entry({})], { systemAddresses: [sys] }));
  // Chain system / precompile addresses refused even without options.
  assert.throws(
    list([entry({ token: '0x0000000000000000000000000000000000001004' })]),
    /system address/);
  assert.throws(
    list([entry({ creator: '0x0000000000000000000000000000000000000071' })]),
    /system address/);
  // Malformed systemAddresses option fails closed, never drops a pin.
  for (const bad of [['junk'], ['0x' + '00'.repeat(20)], 'nope',
    Array(65).fill(sys)]) {
    assert.throws(list([entry({})], { systemAddresses: bad }),
      /systemAddresses/);
  }
});

test('pass 54: collectTokenPages threads systemAddresses; deployer getter', async () => {
  const permitAddress = '0x' + '99'.repeat(20);
  const sys = '0x' + '77'.repeat(20);
  const serve = async () => ({
    chainId: 97, permitAddress, count: 1, nextAfter: null,
    tokens: [{
      name: 'Quantum Cat', symbol: 'QCAT', token: sys, creator: LAUNCHER,
      launchParamsHash: '0x' + 'cd'.repeat(32), nonce: '1',
      blockNumber: '10', transactionHash: '0x' + 'ef'.repeat(32),
    }],
  });
  await assert.rejects(
    collectTokenPages(serve, {
      chainId: 97, permitAddress, systemAddresses: [sys],
    }),
    /system address/);
  // deployer() selector pinned; getter whitelisted for inspection.
  assert.equal(SELECTORS.factoryDeployer, '0xd5f39488');
  assert.equal(encodeAddressGetter('deployer'), '0xd5f39488');
  // Deployer in the known-system set classifies blocking.
  const risk = classifyTakeoverBeneficiary({
    beneficiary: sys, codePresent: false,
    knownSystemAddresses: [{ address: sys, label: 'the factory deployer' }],
  });
  assert.equal(risk.blocking, true);
  assert.match(risk.warning, /factory deployer/);
});

test('pass 54: page wiring — pinning, slippage binding, chainId, banner, logs', () => {
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
  // Takeover load/propose/inspect pinned; no unpinned takeover reads.
  const load = app.slice(
    app.indexOf('async function takeoverLoad'),
    app.indexOf('function assertTakeoverSnapshotCurrent'));
  assert.match(load, /const \{ blockTag, blockTimestamp \} = await pinnedHead\(\);/);
  assert.ok((load.match(/, blockTag\)/g) || []).length >= 6);
  assert.doesNotMatch(load, /, 'latest'\)/);
  const inspect = app.slice(
    app.indexOf('async function inspectTakeoverBeneficiary'),
    app.indexOf('function showBeneficiaryRisk'));
  assert.doesNotMatch(inspect, /, 'latest'[\])]/);
  assert.match(inspect, /\['deployer', 'the factory deployer'\]/);
  assert.match(app, /inspectTakeoverBeneficiary\(\s*beneficiary, distributor, blockTag\)/);
  // Displayed quote binds slippage; quote text shows input + min-out.
  assert.match(app, /displayed\.slippageBps !== fresh\.slippageBps/);
  assert.match(app, /slippageBps: bps,/);
  assert.match(app, /BNB in: net out/);
  assert.match(app, /PQT in: BNB out/);
  assert.match(app, /min-out \$\{formatUnits\(applySlippageBps/);
  // send() binds chainId from CONFIG.
  assert.match(app, /chainId: '0x' \+ CONFIG\.chainId\.toString\(16\)/);
  // Banner guard: mainnet config under testnet banner refuses.
  assert.match(html, /id="networkBanner"/);
  assert.match(app, /CONFIG\.chainId === 56/);
  assert.match(app, /refusing to start/);
  assert.ok(app.indexOf('networkBanner') < app.indexOf('const ACTION_BUTTONS'));
  // Permit 201 undecodable body gets the slot-burned warning.
  assert.match(app, /permit response could not be decoded/);
  assert.match(app, /retrying is refused while it is live \(up to 24h\)/);
  // Pre-sign summaries: buy input+refund, approve spender/amount/
  // token + persistence, withdraw id + locked amount.
  assert.match(app, /buy \$\{formatUnits\(bnbIn\)\} BNB in/);
  assert.match(app, /approve spender \$\{CONFIG\.demoCurve\}/);
  assert.match(app, /approve spender \$\{CONFIG\.revenueTakeover\}/);
  assert.match(app, /allowance stays live until spent or/);
  assert.match(app, /withdraw proposal #\$\{proposal\.id\}: unlock/);
  // Token list passes CONFIG system addresses to the decoder
  // (pass 59: the complete shared deployment set).
  assert.match(app, /systemAddresses:\s*deploymentSystemAddresses\(CONFIG\)/);
});

test('pass 55: token-list chain verification binds registry + metadata', async () => {
  // Selectors pinned against cast sig.
  assert.equal(SELECTORS.isLaunchedToken, '0x319f8643');
  assert.equal(SELECTORS.tokenOf, '0xbae667bc');
  assert.equal(SELECTORS.tokenName, '0x06fdde03');
  assert.equal(SELECTORS.tokenSymbol, '0x95d89b41');
  assert.equal(SELECTORS.tokenCreator, '0x02d05d3f');
  assert.equal(encodeAddressGetter('creator'), SELECTORS.tokenCreator);

  const launchpad = '0x' + 'aa'.repeat(20);
  const entry = {
    name: 'Quantum Cat',
    symbol: 'QCAT',
    token: '0x' + 'bb'.repeat(20),
    creator: '0x' + '22'.repeat(20),
    launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1',
    blockNumber: '12345',
    transactionHash: '0x' + 'ef'.repeat(32),
  };
  const word = (v) => '0x' + v.toString(16).padStart(64, '0');
  const addrWord = (a) => word(BigInt(a));
  const abiString = (str) => {
    const bytes = new TextEncoder().encode(str);
    const padded = Math.ceil(bytes.length / 32) * 32;
    const buf = new Uint8Array(padded);
    buf.set(bytes);
    return word(32n) + word(BigInt(bytes.length)).slice(2) +
      bytesToHex(buf).slice(2);
  };
  // Honest chain answers; `overrides` keyed by selector.
  const chain = (overrides = {}) => async (to, data) => {
    const sel = data.slice(0, 10);
    if (sel in overrides) return overrides[sel](to, data);
    if (to === launchpad && sel === SELECTORS.isLaunchedToken) {
      assert.equal(data, encodeIsLaunchedToken(entry.token));
      return word(1n);
    }
    if (to === launchpad && sel === SELECTORS.tokenOf) {
      assert.equal(data, encodeTokenOf(entry.launchParamsHash));
      return addrWord(entry.token);
    }
    if (to === entry.token && sel === SELECTORS.tokenName) {
      return abiString(entry.name);
    }
    if (to === entry.token && sel === SELECTORS.tokenSymbol) {
      return abiString(entry.symbol);
    }
    if (to === entry.token && sel === SELECTORS.tokenCreator) {
      return addrWord(entry.creator);
    }
    throw new Error(`unexpected call ${to} ${sel}`);
  };
  assert.equal(
    await verifyTokenListOnChain([entry], chain(), { launchpad }), 1);
  assert.equal(await verifyTokenListOnChain([], chain(), { launchpad }), 0);

  // Every substitution a compromised API could try rejects the list.
  const rejects = (overrides, pattern) => assert.rejects(
    verifyTokenListOnChain([entry], chain(overrides), { launchpad }),
    pattern);
  await rejects(
    { [SELECTORS.isLaunchedToken]: () => word(0n) }, /not launched/);
  await rejects(
    { [SELECTORS.tokenOf]: () => addrWord('0x' + '99'.repeat(20)) },
    /different token/);
  await rejects(
    { [SELECTORS.tokenName]: () => abiString('Quantum Dog') },
    /name mismatch/);
  await rejects(
    { [SELECTORS.tokenSymbol]: () => abiString('QDOG') },
    /symbol mismatch/);
  await rejects(
    { [SELECTORS.tokenCreator]: () => addrWord('0x' + '33'.repeat(20)) },
    /creator mismatch/);
  // Malformed returndata and RPC failure fail closed too.
  await rejects({ [SELECTORS.tokenName]: () => '0x' }, /ABI string/);
  await rejects(
    { [SELECTORS.isLaunchedToken]: () => { throw new Error('rpc down'); } },
    /rpc down/);
  // Undecoded / oversized input never reaches the chain.
  await assert.rejects(
    verifyTokenListOnChain([{ ...entry, token: '0x1234' }], chain(),
      { launchpad }),
    /malformed for verification/);
  await assert.rejects(
    verifyTokenListOnChain(
      Array.from({ length: TOKEN_LIST_VERIFY_CAP + 1 }, () => entry),
      chain(), { launchpad }),
    /verification cap/);

  // Strict ABI string decoding: canonical shape only.
  assert.equal(decodeAbiString(abiString('QCAT'), 'symbol()', 64), 'QCAT');
  assert.equal(decodeAbiString(abiString(''), 'name()', 256), '');
  const long = abiString('x'.repeat(65));
  assert.throws(() => decodeAbiString(long, 'symbol()', 64), /ABI string/);
  // Non-zero padding, trailing bytes, wrong offset, invalid UTF-8.
  const dirtyPad = abiString('QCAT').slice(0, -2) + 'ff';
  assert.throws(() => decodeAbiString(dirtyPad, 'symbol()', 64), /padding/);
  assert.throws(
    () => decodeAbiString(abiString('QCAT') + '00'.repeat(32),
      'symbol()', 64),
    /length mismatch/);
  assert.throws(
    () => decodeAbiString(word(64n) + abiString('QCAT').slice(66),
      'symbol()', 64),
    /head/);
  const badUtf8 = word(32n) + word(1n).slice(2) + 'ff' + '00'.repeat(31);
  assert.throws(() => decodeAbiString(badUtf8, 'name()', 256), /UTF-8/);
});

test('pass 55: page wiring — token list verified before render', () => {
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const load = app.slice(
    app.indexOf('async function loadTokens'),
    app.indexOf('const ACTION_BUTTONS'));
  // Wallet/chain asserted, cap threaded into paging, verification
  // pinned to one block and completed before any DOM rendering.
  assert.match(load, /await assertWallet\(\);/);
  assert.match(load, /pageSize: TOKEN_LIST_VERIFY_CAP/);
  assert.match(load, /maxTokens: TOKEN_LIST_VERIFY_CAP/);
  assert.match(load, /const \{ blockTag \} = await pinnedHead\(\);/);
  assert.match(load, /verifyTokenListOnChain\(/);
  assert.match(load, /\(to, data\) => call\(to, data, blockTag\)/);
  assert.ok(load.indexOf('verifyTokenListOnChain') <
    load.indexOf("document.createElement('li')"));
  // The pass-53 API-asserted warning is gone; the note states the
  // verification block instead.
  assert.doesNotMatch(load, /verify a token address/);
  assert.match(load, /chain-verified at block/);
});

test('pass 56: latest-window collect, verify revalidation, send errors', async () => {
  const permitAddress = '0x' + '11'.repeat(20);
  const entry = (i) => ({
    name: `Token ${i}`,
    symbol: `TK${i}`,
    token: '0x' + 'ab'.repeat(19) + String(i).padStart(2, '0'),
    creator: '0x' + '22'.repeat(20),
    launchParamsHash: '0x' + String(i).padStart(64, '0'),
    nonce: String(i),
    blockNumber: String(100 + i),
    transactionHash: '0x' + 'ef'.repeat(32),
  });
  const serve = (list) => async (after, limit) => ({
    chainId: 97,
    permitAddress,
    tokens: list.slice(after, after + limit),
    count: list.length,
    nextAfter: after + limit < list.length ? after + limit : null,
  });
  // Past the cap the LATEST entries are collected, not the oldest:
  // collecting from 0 froze the listing once launch cap+1 landed.
  const five = [1, 2, 3, 4, 5].map(entry);
  const latest = await collectLatestTokenPages(serve(five), {
    chainId: 97, permitAddress, pageSize: 2, maxTokens: 2,
  });
  assert.deepEqual(latest.tokens.map((t) => t.name), ['Token 4', 'Token 5']);
  assert.equal(latest.count, 5);
  assert.equal(latest.truncated, true);
  assert.equal(latest.omitted, 3);
  // Under the cap everything is collected, nothing omitted.
  const all = await collectLatestTokenPages(serve(five), {
    chainId: 97, permitAddress, pageSize: 2, maxTokens: 200,
  });
  assert.equal(all.tokens.length, 5);
  assert.equal(all.omitted, 0);
  assert.equal(all.truncated, false);
  // Empty index: probe only, no window fetch.
  let fetches = 0;
  const empty = await collectLatestTokenPages(
    async (after, limit) => { fetches++; return serve([])(after, limit); },
    { chainId: 97, permitAddress, pageSize: 2, maxTokens: 2 });
  assert.equal(empty.count, 0);
  assert.equal(fetches, 1);
  // A launch landing between probe and window fetch moves the
  // count: one re-probe recovers instead of refusing the list.
  let grown = false;
  const raced = await collectLatestTokenPages(
    async (after, limit) => {
      const page = await serve(grown ? [...five, entry(6)] : five)(
        after, limit);
      if (!grown && after === 0 && limit === 1) grown = true;
      return page;
    },
    { chainId: 97, permitAddress, pageSize: 2, maxTokens: 2 });
  assert.equal(raced.count, 6);
  assert.deepEqual(raced.tokens.map((t) => t.name), ['Token 5', 'Token 6']);

  // Verify revalidation mirrors the decoder (pass 56): duplicates,
  // zero fields, forbidden chars, missing fields never reach RPC.
  const launchpad = '0x' + 'aa'.repeat(20);
  let calls = 0;
  const noCall = async () => { calls++; throw new Error('must not call'); };
  const good = entry(1);
  for (const bad of [
    [good, good],
    [{ ...good, creator: '0x' + '00'.repeat(20) }],
    [{ ...good, launchParamsHash: '0x' + '00'.repeat(32) }],
    [{ ...good, name: 'Token\u202e1' }],
    [{ ...good, name: ' Token 1' }],
    [{ ...good, blockNumber: '0' }],
    [{ ...good, nonce: '01' }],
    [{ name: good.name, symbol: good.symbol, token: good.token,
       creator: good.creator, launchParamsHash: good.launchParamsHash }],
  ]) {
    await assert.rejects(
      verifyTokenListOnChain(bad, noCall, { launchpad }),
      /malformed for verification/);
  }
  assert.equal(calls, 0);
  // Nonce 0 verifies like any other entry (index/API keep it).
  const word = (v) => '0x' + v.toString(16).padStart(64, '0');
  const abiString = (str) => {
    const bytes = new TextEncoder().encode(str);
    const buf = new Uint8Array(Math.ceil(bytes.length / 32) * 32);
    buf.set(bytes);
    return word(32n) + word(BigInt(bytes.length)).slice(2) +
      bytesToHex(buf).slice(2);
  };
  const chain = async (to, data) => {
    const sel = data.slice(0, 10);
    if (sel === SELECTORS.isLaunchedToken) return word(1n);
    if (sel === SELECTORS.tokenOf) return word(BigInt(good.token));
    if (sel === SELECTORS.tokenName) return abiString(good.name);
    if (sel === SELECTORS.tokenSymbol) return abiString(good.symbol);
    if (sel === SELECTORS.tokenCreator) return word(BigInt(good.creator));
    throw new Error(`unexpected ${sel}`);
  };
  assert.equal(await verifyTokenListOnChain(
    [{ ...good, nonce: '0' }], chain, { launchpad }), 1);
  // Entry launched after the pinned block is RPC lag, not a lie.
  await assert.rejects(
    verifyTokenListOnChain([good], chain,
      { launchpad, pinnedBlock: 50n }),
    /behind the index/);
  assert.equal(await verifyTokenListOnChain(
    [good], chain, { launchpad, pinnedBlock: 101n }), 1);
  // tokenCount selector pinned against cast sig.
  assert.equal(SELECTORS.factoryTokenCount, '0x9f181b5e');

  // Only EIP-1193 4001 proves a send did not happen.
  assert.equal(isWalletUserRejection({ code: 4001 }), true);
  assert.equal(isWalletUserRejection({ code: -32603 }), false);
  assert.equal(isWalletUserRejection(new Error('timeout')), false);
  assert.equal(isWalletUserRejection(null), false);
  assert.equal(isWalletUserRejection('4001'), false);
});

test('pass 56: page wiring — stale list cleared, chain re-asserted', () => {
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const load = app.slice(
    app.indexOf('async function loadTokens'),
    app.indexOf('const ACTION_BUTTONS'));
  // Old list cleared before any await that can fail; latest-window
  // collector; wallet re-asserted after collect and after verify;
  // count anchored to factory.tokenCount at the pinned block.
  assert.ok(load.indexOf("$('tokenList').replaceChildren()") <
    load.indexOf('collectLatestTokenPages'));
  assert.match(load, /collectLatestTokenPages\(/);
  assert.ok((load.match(/await assertWallet\(\);/g) ?? []).length >= 3);
  assert.match(load, /pinnedBlock/);
  assert.match(load, /SELECTORS\.factoryTokenCount/);
  assert.match(load, /deploymentSystemAddresses\(CONFIG\)/);
  assert.match(load, /Showing latest/);
  // Send errors: non-4001 tagged as may-have-been-sent; simulate
  // re-asserts the wallet before eth_call.
  assert.match(app, /throw wrapSendError\(e\);/);
  const simulate = app.slice(
    app.indexOf('async function simulate'),
    app.indexOf('function requireAccount'));
  assert.ok(simulate.indexOf('await assertWallet()') <
    simulate.indexOf("rpcRead('eth_call'"));
});

test('pending-tx guard: pure decision blocks until outcome known', () => {
  const hash = '0x' + 'cd'.repeat(32);
  // No record: nothing blocks.
  assert.equal(pendingTxBlock(null), null);
  assert.equal(pendingTxBlock(undefined), null);
  // Recorded hash, receipt unread or pending: blocks, naming
  // the flow and hash so the user can find it in the wallet.
  for (const state of [null, 'pending']) {
    const block = pendingTxBlock({ label: 'buy', hash }, state);
    assert.equal(block.kind, 'pending');
    assert.match(block.message, /buy/);
    assert.ok(block.message.includes(hash));
    // Audit fix: a tx cancelled/replaced in the wallet never
    // mines, so the pending message must name the reload exit
    // (like the sent-unknown wording), not only "wait".
    assert.match(block.message, /cancelled or replaced/);
    assert.match(block.message, /reload the page/);
  }
  // Mined either way: outcome known, slot may clear.
  assert.equal(pendingTxBlock({ label: 'buy', hash }, 'success'), null);
  assert.equal(pendingTxBlock({ label: 'sell approve', hash }, 'reverted'), null);
  // Sent-unknown blocks regardless of any receipt claim, until
  // reload; the message must say so.
  const unknown = pendingTxBlock({ label: 'takeover vote', sentUnknown: true });
  assert.equal(unknown.kind, 'sent-unknown');
  assert.match(unknown.message, /takeover vote/);
  assert.match(unknown.message, /reload/);
  assert.equal(
    pendingTxBlock({ label: 'buy', sentUnknown: true }, 'success').kind,
    'sent-unknown');
  // Malformed records fail closed like sent-unknown: no label,
  // zero/malformed hash, hash+sentUnknown together, non-object.
  for (const bad of [
    {}, { label: 'buy' }, { hash }, { label: '', hash },
    { label: 'buy', hash: '0x' + '00'.repeat(32) },
    { label: 'buy', hash: '0x1234' },
    { label: 'buy', hash, sentUnknown: true },
    'buy', 42,
  ]) {
    assert.equal(pendingTxBlock(bad).kind, 'sent-unknown', JSON.stringify(bad));
  }
  // A receipt state validateTxReceipt never returns must not
  // clear the slot.
  assert.equal(
    pendingTxBlock({ label: 'buy', hash }, 'confirmed').kind, 'sent-unknown');
});

test('pending-tx guard: page wiring — first-line assert, 8 guarded sends', () => {
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const bodyOf = (name, next) => app.slice(
    app.indexOf(`async function ${name}`),
    next ? app.indexOf(next, app.indexOf(`async function ${name}`)) : undefined);
  // assertNoPendingTx is the first statement of every non-launch
  // send flow, before quote-arming / loads / approve branches.
  const flows = [
    ['buy', 'async function quoteSell', 'quoteBuy(false)'],
    ['sell', 'let issuedPermitCache', 'quoteSell(false)'],
    ['takeoverPropose', 'async function takeoverLoad', 'pinnedHead()'],
    ['takeoverVote', 'async function takeoverWithdraw', 'takeoverLoad()'],
    ['takeoverWithdraw', 'async function takeoverExecute', 'takeoverLoad()'],
    ['takeoverExecute', 'async function loadTokens', 'takeoverLoad()'],
  ];
  for (const [name, next, firstRead] of flows) {
    const body = bodyOf(name, next);
    assert.match(body, /\{\n  await assertNoPendingTx\(\);/, name);
    assert.ok(
      body.indexOf('await assertNoPendingTx()') < body.indexOf(firstRead),
      `${name}: pending assert precedes ${firstRead}`);
  }
  // Sell/vote approve branches sit behind the entry assert too.
  for (const [name, next] of [
    ['sell', 'let issuedPermitCache'],
    ['takeoverVote', 'async function takeoverWithdraw'],
  ]) {
    const body = bodyOf(name, next);
    assert.ok(body.indexOf('await assertNoPendingTx()') <
      body.indexOf('encodeApprove'), `${name}: assert before approve`);
  }
  // Exactly the 8 non-launch send sites go through guardedSend,
  // with distinct labels.
  const guarded = [...app.matchAll(/await guardedSend\('([^']+)'/g)]
    .map((m) => m[1]);
  assert.deepEqual(guarded.sort(), [
    'buy', 'sell', 'sell approve', 'takeover execute',
    'takeover propose', 'takeover vote', 'takeover vote approve',
    'takeover withdraw',
  ]);
  // The only bare send() call sites are inside guardedSend
  // itself and the (untouched) launch flow.
  assert.equal((app.match(/await send\(/g) ?? []).length, 2);
  const guardedBody = bodyOf('guardedSend', 'async function ensureWiringVerified');
  assert.match(guardedBody, /await send\(to, data, valueWei\)/);
  assert.match(guardedBody, /pendingTx = \{ label, sentUnknown: true \}/);
  assert.match(guardedBody, /pendingTx = \{ label, hash \}/);
  // Pass 59: hash records persist to shared storage; the
  // sentUnknown branch must not write anything.
  assert.match(guardedBody, /writeStoredPendingTx\(pendingTx\)/);
  assert.equal((guardedBody.match(/writeStoredPendingTx/g) ?? []).length, 1);
  assert.match(guardedBody, /e\?\.txMayHaveBeenSent/);
  const launchBody = bodyOf('launch', 'function votingEndText');
  assert.match(launchBody, /await send\(CONFIG\.launchpad, data\)/);
  assert.doesNotMatch(launchBody, /guardedSend/);
  // Pass 59: launch joins the shared pending guard and persists
  // its sent hash (never the permit signature).
  assert.match(launchBody, /await assertNoPendingTx\(\);/);
  assert.match(launchBody, /pendingTx = \{ label: 'launch', hash \}/);
  assert.match(launchBody, /writeStoredPendingTx\(pendingTx\)/);
  assert.doesNotMatch(launchBody, /localStorage\.setItem\([^)]*signature/);
  // Receipt gate: validate (throws on malformed, slot kept)
  // before the only clear; connect() never touches the slot.
  const assertBody = bodyOf('assertNoPendingTx', 'async function guardedSend');
  assert.ok(assertBody.indexOf('validateTxReceipt(') <
    assertBody.indexOf('pendingTx = null'));
  assert.match(assertBody, /pendingTxBlock\(record, receiptState\)/);
  const connectBody = bodyOf('connect', 'async function quoteBuy');
  assert.doesNotMatch(connectBody, /pendingTx/);
});

test('config wiring: selectors pinned, economics constants exact', () => {
  // Pinned against `cast sig` for each getter signature.
  assert.equal(SELECTORS.permitContract, '0xe39f4dcb'); // permitContract()
  assert.equal(SELECTORS.permitConsumer, '0xb4fd7296'); // consumer()
  assert.equal(SELECTORS.permitAuthorityPkHash, '0x8fecf181'); // authorityPkHash()
  assert.equal(SELECTORS.contractFactory, '0xc45a0155'); // factory()
  assert.equal(SELECTORS.permitVerifier, '0x2b7ac3f3'); // verifier()
  assert.equal(SELECTORS.tokenCurve, '0x7165485d'); // curve()
  assert.equal(SELECTORS.factoryCreatorShareBps, '0xb1a25c94'); // creatorShareBps()
  assert.equal(SELECTORS.factoryVirtualBnbReserve, '0xeb431dd4'); // virtualBnbReserve()
  assert.equal(SELECTORS.factoryTokensForSaleBps, '0x0dcca87a'); // tokensForSaleBps()
  assert.equal(encodeAddressGetter('permitContract'), SELECTORS.permitContract);
  assert.equal(encodeAddressGetter('consumer'), SELECTORS.permitConsumer);
  assert.equal(encodeAddressGetter('factory'), SELECTORS.contractFactory);
  assert.equal(encodeAddressGetter('verifier'), SELECTORS.permitVerifier);
  assert.equal(encodeAddressGetter('curve'), SELECTORS.tokenCurve);
  assert.equal(encodeFactoryUintGetter('creatorShareBps'),
    SELECTORS.factoryCreatorShareBps);
  assert.equal(encodeFactoryUintGetter('graduationThreshold'),
    SELECTORS.curveGraduationThreshold);
  assert.throws(() => encodeFactoryUintGetter('platform'));
  assert.throws(() => encodeAddressGetter('creatorShareBps'));
  // Economics live in code, not config (CC parameters).
  assert.deepEqual({ ...EXPECTED_FACTORY_ECONOMICS }, {
    creatorShareBps: 7000n,
    virtualBnbReserve: 5n * 10n ** 18n,
    graduationThreshold: 16n * 10n ** 18n,
    tokensForSaleBps: 8500n,
    lpRecipient: '0x000000000000000000000000000000000000dead',
  });
  // bytes32 word decoder: strict one word, lowercase out.
  assert.equal(decodeBytes32('0x' + 'AB'.repeat(32)), '0x' + 'ab'.repeat(32));
  assert.throws(() => decodeBytes32('0x1234'));
  assert.throws(() => decodeBytes32('0x'));
  assert.throws(() => decodeBytes32(null));
});

test('config wiring: pointer graph + economics verified, fail closed', async () => {
  const addrWord = (a) => '0x' + a.toLowerCase().slice(2).padStart(64, '0');
  const uintWord = (v) => '0x' + v.toString(16).padStart(64, '0');
  const platform = '0x' + '77'.repeat(20);
  const answers = new Map();
  const put = (to, data, value) =>
    answers.set(`${to.toLowerCase()}|${data}`, value);
  const putAddr = (to, getter, value) =>
    put(to, encodeAddressGetter(getter), addrWord(value));
  putAddr(CONFIG.launchpad, 'permitContract', CONFIG.launchPermit);
  putAddr(CONFIG.launchpad, 'factory', CONFIG.tokenFactory);
  putAddr(CONFIG.launchPermit, 'consumer', CONFIG.launchpad);
  put(CONFIG.launchPermit, SELECTORS.permitAuthorityPkHash,
    CONFIG.authorityPkHash.toLowerCase());
  putAddr(CONFIG.launchPermit, 'verifier', CONFIG.verifier);
  putAddr(CONFIG.tokenFactory, 'launchpad', CONFIG.launchpad);
  putAddr(CONFIG.tokenFactory, 'takeover', CONFIG.revenueTakeover);
  putAddr(CONFIG.tokenFactory, 'distributorDeployer', CONFIG.distributorDeployer);
  putAddr(CONFIG.tokenFactory, 'launchDeployer', CONFIG.launchDeployer);
  putAddr(CONFIG.revenueTakeover, 'factory', CONFIG.tokenFactory);
  put(CONFIG.tokenFactory, encodeCurveOf(CONFIG.demoToken),
    addrWord(CONFIG.demoCurve));
  putAddr(CONFIG.demoToken, 'curve', CONFIG.demoCurve);
  putAddr(CONFIG.demoToken, 'factory', CONFIG.tokenFactory);
  // Pass 59: verifier helper pin, demo curve pointers, demo
  // token tax recipient == registry distributor.
  putAddr(CONFIG.verifier, 'f1600Helper', CONFIG.f1600Helper);
  putAddr(CONFIG.demoCurve, 'token', CONFIG.demoToken);
  putAddr(CONFIG.demoCurve, 'factory', CONFIG.tokenFactory);
  putAddr(CONFIG.demoCurve, 'pancakeFactory',
    EXPECTED_PANCAKE_WIRING[CONFIG.chainId].pancakeFactory);
  putAddr(CONFIG.demoCurve, 'wbnb',
    EXPECTED_PANCAKE_WIRING[CONFIG.chainId].wbnb);
  putAddr(CONFIG.demoCurve, 'lpRecipient',
    EXPECTED_FACTORY_ECONOMICS.lpRecipient);
  const demoDistributor = '0x' + '88'.repeat(20);
  put(CONFIG.tokenFactory, encodeDistributorOf(CONFIG.demoToken),
    addrWord(demoDistributor));
  putAddr(CONFIG.demoToken, 'taxRecipient', demoDistributor);
  for (const field of [
    'creatorShareBps', 'virtualBnbReserve',
    'graduationThreshold', 'tokensForSaleBps',
  ]) {
    put(CONFIG.tokenFactory, encodeFactoryUintGetter(field),
      uintWord(EXPECTED_FACTORY_ECONOMICS[field]));
  }
  putAddr(CONFIG.tokenFactory, 'lpRecipient',
    EXPECTED_FACTORY_ECONOMICS.lpRecipient);
  putAddr(CONFIG.tokenFactory, 'pancakeFactory',
    EXPECTED_PANCAKE_WIRING[CONFIG.chainId].pancakeFactory);
  putAddr(CONFIG.tokenFactory, 'wbnb',
    EXPECTED_PANCAKE_WIRING[CONFIG.chainId].wbnb);
  putAddr(CONFIG.tokenFactory, 'platform', platform);

  let calls = 0;
  const callFrom = (map) => async (to, data) => {
    calls++;
    const key = `${to.toLowerCase()}|${data}`;
    if (!map.has(key)) throw new Error(`unexpected call ${key}`);
    return map.get(key);
  };
  // Happy path against the real pinned config shape.
  calls = 0;
  assert.equal(await verifyConfigWiring(callFrom(answers), CONFIG), 29);
  assert.equal(calls, 29);
  // Audit fix: the same stack shape on mainnet (chain 56)
  // passes only with the canonical Pancake/WBNB pins; the
  // Chapel pair under a mainnet config refuses.
  const mainnetAnswers = new Map(answers);
  mainnetAnswers.set(
    `${CONFIG.tokenFactory.toLowerCase()}|${encodeAddressGetter('pancakeFactory')}`,
    addrWord(EXPECTED_PANCAKE_WIRING[56].pancakeFactory));
  mainnetAnswers.set(
    `${CONFIG.tokenFactory.toLowerCase()}|${encodeAddressGetter('wbnb')}`,
    addrWord(EXPECTED_PANCAKE_WIRING[56].wbnb));
  // Pass 59: the demo curve carries the same chain pins.
  mainnetAnswers.set(
    `${CONFIG.demoCurve.toLowerCase()}|${encodeAddressGetter('pancakeFactory')}`,
    addrWord(EXPECTED_PANCAKE_WIRING[56].pancakeFactory));
  mainnetAnswers.set(
    `${CONFIG.demoCurve.toLowerCase()}|${encodeAddressGetter('wbnb')}`,
    addrWord(EXPECTED_PANCAKE_WIRING[56].wbnb));
  assert.equal(
    await verifyConfigWiring(callFrom(mainnetAnswers),
      { ...CONFIG, chainId: 56 }), 29);
  await assert.rejects(
    verifyConfigWiring(callFrom(answers), { ...CONFIG, chainId: 56 }),
    /pancakeFactory\(\)/);

  const wrong = '0x' + '99'.repeat(20);
  const mutated = (to, data, value) => {
    const map = new Map(answers);
    map.set(`${to.toLowerCase()}|${data}`, value);
    return map;
  };
  // Each mismatch class refuses: pointers in every direction,
  // pk hash, demo pair, economics, LP recipient, platform.
  const mismatches = [
    mutated(CONFIG.launchpad, encodeAddressGetter('permitContract'), addrWord(wrong)),
    mutated(CONFIG.launchpad, encodeAddressGetter('factory'), addrWord(wrong)),
    mutated(CONFIG.launchPermit, encodeAddressGetter('consumer'), addrWord(wrong)),
    mutated(CONFIG.launchPermit, SELECTORS.permitAuthorityPkHash, '0x' + '12'.repeat(32)),
    mutated(CONFIG.launchPermit, encodeAddressGetter('verifier'), addrWord(wrong)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('launchpad'), addrWord(wrong)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('takeover'), addrWord(wrong)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('distributorDeployer'), addrWord(wrong)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('launchDeployer'), addrWord(wrong)),
    mutated(CONFIG.revenueTakeover, encodeAddressGetter('factory'), addrWord(wrong)),
    mutated(CONFIG.tokenFactory, encodeCurveOf(CONFIG.demoToken), addrWord(wrong)),
    mutated(CONFIG.demoToken, encodeAddressGetter('curve'), addrWord(wrong)),
    mutated(CONFIG.demoToken, encodeAddressGetter('factory'), addrWord(wrong)),
    // Pass 59: helper pin, demo curve pointers/pins, tax
    // recipient vs registry distributor (either side lying).
    mutated(CONFIG.verifier, encodeAddressGetter('f1600Helper'), addrWord(wrong)),
    mutated(CONFIG.demoCurve, encodeAddressGetter('token'), addrWord(wrong)),
    mutated(CONFIG.demoCurve, encodeAddressGetter('factory'), addrWord(wrong)),
    mutated(CONFIG.demoCurve, encodeAddressGetter('pancakeFactory'), addrWord(wrong)),
    mutated(CONFIG.demoCurve, encodeAddressGetter('wbnb'), addrWord(wrong)),
    mutated(CONFIG.demoCurve, encodeAddressGetter('lpRecipient'), addrWord(wrong)),
    mutated(CONFIG.demoToken, encodeAddressGetter('taxRecipient'), addrWord(wrong)),
    mutated(CONFIG.tokenFactory, encodeDistributorOf(CONFIG.demoToken), addrWord(wrong)),
    mutated(CONFIG.tokenFactory, encodeDistributorOf(CONFIG.demoToken),
      addrWord('0x' + '00'.repeat(20))),
    mutated(CONFIG.tokenFactory, encodeDistributorOf(CONFIG.demoToken),
      addrWord(CONFIG.launchpad)),
    mutated(CONFIG.tokenFactory, encodeDistributorOf(CONFIG.demoToken),
      addrWord(EXPECTED_FACTORY_ECONOMICS.lpRecipient)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('lpRecipient'), addrWord(wrong)),
    // Audit fix: Pancake/WBNB immutables are value-checked —
    // a fake pair/WBNB (or the two swapped) refuses.
    mutated(CONFIG.tokenFactory, encodeAddressGetter('pancakeFactory'), addrWord(wrong)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('wbnb'), addrWord(wrong)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('pancakeFactory'),
      addrWord(EXPECTED_PANCAKE_WIRING[97].wbnb)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('wbnb'),
      addrWord(EXPECTED_PANCAKE_WIRING[97].pancakeFactory)),
    // Platform: zero, a config system contract, a chain system
    // contract, and the burn address all trap the platform share.
    mutated(CONFIG.tokenFactory, encodeAddressGetter('platform'),
      addrWord('0x' + '00'.repeat(20))),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('platform'),
      addrWord(CONFIG.launchpad)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('platform'),
      addrWord('0x0000000000000000000000000000000000001004')),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('platform'),
      addrWord(EXPECTED_FACTORY_ECONOMICS.lpRecipient)),
    // Platform equal to the pinned Pancake factory, WBNB, or a
    // verifier kernel contract traps the share just as finally.
    mutated(CONFIG.tokenFactory, encodeAddressGetter('platform'),
      addrWord(EXPECTED_PANCAKE_WIRING[97].pancakeFactory)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('platform'),
      addrWord(EXPECTED_PANCAKE_WIRING[97].wbnb)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('platform'),
      addrWord(verifierKernelAddresses(CONFIG.verifier)[0])),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('platform'),
      addrWord(verifierKernelAddresses(CONFIG.verifier)[1])),
    // Pass 59: platform == F1600 helper, platform == demo
    // distributor.
    mutated(CONFIG.tokenFactory, encodeAddressGetter('platform'),
      addrWord(CONFIG.f1600Helper)),
    mutated(CONFIG.tokenFactory, encodeAddressGetter('platform'),
      addrWord(demoDistributor)),
  ];
  for (const field of [
    'creatorShareBps', 'virtualBnbReserve',
    'graduationThreshold', 'tokensForSaleBps',
  ]) {
    mismatches.push(mutated(CONFIG.tokenFactory,
      encodeFactoryUintGetter(field),
      uintWord(EXPECTED_FACTORY_ECONOMICS[field] + 1n)));
  }
  for (const map of mismatches) {
    await assert.rejects(verifyConfigWiring(callFrom(map), CONFIG),
      /config wiring mismatch|platform\(\) is|distributorOf\(demoToken\) is/);
  }
  // Malformed returndata fails closed, never reads as a match:
  // short word, empty (EOA answer), address word with high bits.
  for (const bad of ['0x1234', '0x', '0x' + 'ff'.repeat(32), null]) {
    const map = mutated(CONFIG.launchPermit,
      encodeAddressGetter('consumer'), bad);
    await assert.rejects(verifyConfigWiring(callFrom(map), CONFIG));
  }
  // RPC failure propagates (fail closed, memo stays unset).
  await assert.rejects(
    verifyConfigWiring(async () => { throw new Error('rpc down'); }, CONFIG),
    /rpc down/);
  // Malformed config refuses before any call: duplicates, zero
  // address, missing field, zero pk hash, non-function call.
  calls = 0;
  for (const badConfig of [
    { ...CONFIG, demoCurve: CONFIG.demoToken },
    { ...CONFIG, f1600Helper: undefined },
    { ...CONFIG, f1600Helper: CONFIG.verifier },
    { ...CONFIG, launchpad: '0x' + '00'.repeat(20) },
    { ...CONFIG, verifier: undefined },
    { ...CONFIG, authorityPkHash: '0x' + '00'.repeat(32) },
    // Audit fix: no Pancake/WBNB pin for the chain (unknown,
    // missing, or non-integer chain id) fails closed.
    { ...CONFIG, chainId: 1 },
    { ...CONFIG, chainId: undefined },
    { ...CONFIG, chainId: '97' },
    { ...CONFIG, chainId: 97.5 },
    null,
  ]) {
    await assert.rejects(
      verifyConfigWiring(callFrom(answers), badConfig),
      /config/);
  }
  assert.equal(calls, 0);
  await assert.rejects(verifyConfigWiring(null, CONFIG), /call must be/);
});

test('config wiring: page verifies at every flow entry, memoized', () => {
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const bodyOf = (name, next) => app.slice(
    app.indexOf(`async function ${name}`),
    next ? app.indexOf(next, app.indexOf(`async function ${name}`)) : undefined);
  const ensure = bodyOf('ensureWiringVerified', '// Preflight');
  // Memoized keyed by chain id, one pinned block, wallet
  // re-asserted after verification.
  assert.match(ensure, /wiringVerifiedChainId !== CONFIG\.chainId/);
  assert.match(ensure, /pinnedHead\(\)/);
  assert.match(ensure, /verifyConfigWiring\(\s*\(to, data\) => call\(to, data, blockTag\), CONFIG\)/);
  assert.ok(ensure.lastIndexOf('await assertWallet()') >
    ensure.indexOf('verifyConfigWiring('));
  // Audit fix: the memo assignment comes after the FINAL
  // assertWallet, with no await between assert and assignment —
  // a chain switch during the verification reads must not
  // poison the memo with wrong-chain results.
  const memoAt = ensure.indexOf('wiringVerifiedChainId = CONFIG.chainId');
  const finalAssertEnd = ensure.lastIndexOf('await assertWallet();') +
    'await assertWallet();'.length;
  assert.ok(memoAt > finalAssertEnd);
  assert.doesNotMatch(ensure.slice(finalAssertEnd, memoAt), /await/);
  // Entry of quote/buy/sell/launch/takeover/loadTokens.
  for (const [name, next] of [
    ['quoteBuy', 'async function buy'],
    ['buy', 'async function quoteSell'],
    ['quoteSell', 'async function sell'],
    ['sell', 'let issuedPermitCache'],
    ['launch', 'function votingEndText'],
    ['takeoverPropose', 'async function takeoverLoad'],
    ['takeoverLoad', 'function assertTakeoverSnapshotCurrent'],
    ['takeoverVote', 'async function takeoverWithdraw'],
    ['takeoverWithdraw', 'async function takeoverExecute'],
    ['takeoverExecute', 'async function loadTokens'],
    ['loadTokens', 'const ACTION_BUTTONS'],
  ]) {
    assert.match(bodyOf(name, next), /await ensureWiringVerified\(\);/, name);
  }
  // Before anything is armed/burned/fetched in each flow class.
  const quote = bodyOf('quoteBuy', 'async function buy');
  assert.ok(quote.indexOf('ensureWiringVerified') <
    quote.indexOf('curveSnapshot'));
  const launch = bodyOf('launch', 'function votingEndText');
  assert.ok(launch.indexOf('ensureWiringVerified') <
    launch.indexOf('buildPermitRequest'));
  const load = bodyOf('loadTokens', 'const ACTION_BUTTONS');
  assert.ok(load.indexOf('ensureWiringVerified') <
    load.indexOf('collectLatestTokenPages'));
});

test('permit recovery: typed data mirrors request proof, distinct type', () => {
  const body = buildPermitRequest({
    launcher: LAUNCHER, name: 'Quantum Cat', symbol: 'QCAT',
    totalSupply: 10n ** 21n, metadataHash: HASH,
  });
  const args = {
    chainId: 97, permitAddress: CONFIG.launchPermit,
    params: body, deadline: 1893456000,
  };
  const recovery = permitRecoveryTypedData(args);
  const request = permitOwnershipTypedData(args);
  assert.equal(recovery.primaryType, 'PermitRecovery');
  // Same domain, same fields, same message as PermitRequest —
  // only the primary type (and therefore the digest) differs,
  // so neither proof replays as the other.
  assert.deepEqual(recovery.domain, request.domain);
  assert.deepEqual(recovery.message, request.message);
  assert.deepEqual(recovery.types.PermitRecovery, request.types.PermitRequest);
  assert.deepEqual(recovery.types.EIP712Domain, request.types.EIP712Domain);
  assert.notEqual(permitRecoveryDigest(args), permitOwnershipDigest(args));
  // Cross-pin against the backend builder's recover purpose:
  // the page mirror and the API verifier must hash identically,
  // or every recovery proof fails signer recovery server-side.
  assert.equal(permitRecoveryDigest(args),
    permitOwnershipDigest({ ...args, purpose: 'recover' }));
  assert.deepEqual(recovery,
    permitOwnershipTypedData({ ...args, purpose: 'recover' }));
  assert.equal(permitRecoveryDigest(args), permitRecoveryDigest(args));
  assert.match(permitRecoveryDigest(args), /^0x[0-9a-f]{64}$/);
  // Validation mirrors the request builder's bounds.
  for (const bad of [
    { ...args, chainId: 0 },
    { ...args, deadline: 0 },
    { ...args, permitAddress: '0x' + '00'.repeat(20) },
    { ...args, params: { ...body, creator: '0x' + '22'.repeat(20) } },
    { ...args, params: { ...body, totalSupply: '1' } },
    { ...args, params: { ...body, metadataHash: '0x' + '00'.repeat(32) } },
    { ...args, params: { ...body, name: 'Bad\u202eName' } },
    { ...args, params: null },
    null,
  ]) {
    assert.throws(() => permitRecoveryTypedData(bad), undefined,
      JSON.stringify(bad));
    assert.throws(() => permitRecoveryDigest(bad));
  }
  // apiErrorCode: only the exact {error:{code}} shape branches.
  assert.equal(apiErrorCode({ error: { code: 'live_permit_exists' } }),
    'live_permit_exists');
  for (const bad of [
    null, {}, { error: 'live_permit_exists' },
    { error: { code: 'Live_Permit_Exists' } },
    { error: { code: 'x'.repeat(65) } },
    { error: { code: 409 } },
  ]) {
    assert.equal(apiErrorCode(bad), null, JSON.stringify(bad));
  }
});

test('permit recovery: page attempts once on the three triggers', () => {
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const launch = app.slice(
    app.indexOf('async function launch'),
    app.indexOf('function votingEndText'));
  // Exactly one recovery endpoint call and one recovery signing:
  // no loop, no second attempt hiding in another flow.
  assert.equal((app.match(/\/permits\/recover`/g) ?? []).length, 1);
  assert.equal((app.match(/permitRecoveryTypedData\(/g) ?? []).length, 1);
  assert.equal((app.match(/permitRecoveryDigest\(/g) ?? []).length, 1);
  // The three triggers tag the original error: transport
  // failure, undecodable 201, 409 live_permit_exists.
  assert.equal((launch.match(/err\.permitRecoveryTrigger = true/g) ?? []).length, 3);
  assert.match(launch, /res\.status === 409 &&\s*apiErrorCode\(json\) === 'live_permit_exists'/);
  // Recovery runs after the original POST, explains itself in
  // the log first, reuses the strict decoder + permit cache,
  // and surfaces the original error on any recovery failure.
  assert.ok(launch.indexOf('/permits`,') < launch.indexOf('/permits/recover`'));
  assert.ok(launch.indexOf('Attempting') < launch.indexOf('/permits/recover`'));
  assert.match(launch, /permit recovered, log seq/);
  assert.match(launch, /throw originalPermitError;/);
  assert.equal(
    (launch.match(/decodePermitIssueResponse\(/g) ?? []).length, 2);
  assert.ok(
    (launch.match(/issuedPermitCache = \{ key: cacheKey, issued \}/g) ?? [])
      .length >= 2);
  // Non-trigger failures (signature, wrong account, other
  // refusals) still throw directly, untagged.
  assert.match(launch, /if \(!e\?\.permitRecoveryTrigger\) throw e;/);
});

test('audit fix: wrapSendError tags every non-4001 send failure', () => {
  // 4001 user rejection propagates untouched — identity, even
  // frozen — as proof nothing was sent.
  const rejection = Object.freeze({ code: 4001, message: 'user rejected' });
  assert.equal(wrapSendError(rejection), rejection);
  assert.equal(wrapSendError(rejection).txMayHaveBeenSent, undefined);
  // String / number rejections used to bypass the pending guard.
  for (const [raw, message] of [
    ['wallet exploded', 'wallet exploded'],
    [42, '42'],
    [-32603n, '-32603'],
    [false, 'false'],
  ]) {
    const wrapped = wrapSendError(raw);
    assert.ok(wrapped instanceof Error);
    assert.equal(wrapped.txMayHaveBeenSent, true);
    assert.equal(wrapped.message, message);
    assert.equal(wrapped.cause, raw);
  }
  // Frozen error object: no masking TypeError, original not
  // mutated, message + code preserved on the wrapper.
  const frozen = Object.freeze({ code: -32603, message: 'internal error' });
  const wrappedFrozen = wrapSendError(frozen);
  assert.notEqual(wrappedFrozen, frozen);
  assert.equal(wrappedFrozen.txMayHaveBeenSent, true);
  assert.equal(wrappedFrozen.message, 'internal error');
  assert.equal(wrappedFrozen.code, -32603);
  assert.equal(frozen.txMayHaveBeenSent, undefined);
  // Plain Error and messageless / nullish failures still tag.
  const plain = new Error('timeout');
  assert.equal(wrapSendError(plain).message, 'timeout');
  assert.equal(wrapSendError(plain).txMayHaveBeenSent, true);
  for (const raw of [null, undefined, '', {}, { code: 'x' }]) {
    const wrapped = wrapSendError(raw);
    assert.ok(wrapped instanceof Error);
    assert.equal(wrapped.txMayHaveBeenSent, true);
    assert.ok(wrapped.message.length > 0);
  }
  assert.equal(wrapSendError({ code: 'x' }).code, 'x');
  // Throwing getters cannot mask the failure or fake a 4001.
  const hostile = {};
  Object.defineProperty(hostile, 'code', {
    get() { throw new Error('nope'); },
  });
  Object.defineProperty(hostile, 'message', {
    get() { throw new Error('nope'); },
  });
  assert.equal(isWalletUserRejection(hostile), false);
  assert.equal(wrapSendError(hostile).txMayHaveBeenSent, true);
  // Page wiring: both send() failure sites throw the wrapper;
  // nothing in the page mutates a wallet error object.
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const send = app.slice(
    app.indexOf('async function send('),
    app.indexOf('// Entry guard'));
  assert.equal((send.match(/throw wrapSendError\(e\);/g) ?? []).length, 2);
  assert.doesNotMatch(app, /\.txMayHaveBeenSent = true/);
});

test('audit fix: CREATE derivation + verifier kernels blocked', () => {
  // Independent vectors from Foundry `cast compute-address`
  // (sender 0x6ac7...dbf0): nonce 0 exercises the empty-string
  // RLP encoding, 127/128 the single-byte boundary, 255/256
  // the length-prefixed form. RLP for nonce 0 is
  // d6 94 <20-byte sender> 80; last 20 bytes of its keccak256.
  const sender = '0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0';
  assert.equal(deriveCreateAddress(sender, 0),
    '0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d');
  assert.equal(deriveCreateAddress(sender, 1),
    '0x343c43a37d37dff08ae8c4a11544c718abb4fcf8');
  assert.equal(deriveCreateAddress(sender, 127),
    '0x06d9a77f5e4b311bae8d559db9cdb4df94104aa0');
  assert.equal(deriveCreateAddress(sender, 128),
    '0x08e190dcb7b73f5fcdabb43e102215c83659a76d');
  assert.equal(deriveCreateAddress(sender, 255),
    '0x3ef7c1a519e4b4431e317d7839340e3139b03c65');
  assert.equal(deriveCreateAddress(sender, 256n),
    '0x3837c1ae70354f670550c746580199ac6a73cb0a');
  assert.equal(
    deriveCreateAddress('0x0000000000000000000000000000000000000000', 0),
    '0xbd770416a3345f91e4b34576cb804a576fa48eb1');
  // Malformed deployer / nonce refuse instead of deriving junk.
  for (const [deployer, nonce] of [
    ['0x1234', 1], [sender, -1], [sender, 1.5], [sender, '1'],
    [sender, 2n ** 64n], [null, 1],
  ]) {
    assert.throws(() => deriveCreateAddress(deployer, nonce));
  }
  // Chapel verifier kernels, cross-checked with
  // `cast compute-address <verifier> --nonce 1|2`.
  const kernels = verifierKernelAddresses(CONFIG.verifier);
  assert.deepEqual([...kernels], [
    '0x292077cb7424723b66ec15835eac2496a358d598',
    '0xc9f4346f8e671cb1a8d907629858a93c6a969d4c',
  ]);
  // Distinct from every pinned config address, and classify as
  // blocking system beneficiaries.
  const configAddresses = Object.values(CONFIG)
    .filter((v) => typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v))
    .map((v) => v.toLowerCase());
  for (const [i, kernel] of kernels.entries()) {
    assert.ok(!configAddresses.includes(kernel));
    const risk = classifyTakeoverBeneficiary({
      beneficiary: kernel,
      knownSystemAddresses: kernels.map((address, j) => ({
        address,
        label: `an ML-DSA verifier kernel contract (CREATE nonce ${j + 1})`,
      })),
      codePresent: true,
    });
    assert.equal(risk.kind, 'system', `kernel ${i + 1}`);
    assert.equal(risk.blocking, true);
    assert.match(risk.label, new RegExp(`CREATE nonce ${i + 1}`));
  }
  // Page wiring: inspection uses the shared deployment system
  // set (pass 59; kernels included via deploymentSystemAddresses)
  // for the early block.
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const inspect = app.slice(
    app.indexOf('async function inspectTakeoverBeneficiary'),
    app.indexOf('function showBeneficiaryRisk'));
  assert.match(inspect, /deploymentSystemAddresses\(CONFIG\)/);
  assert.ok(inspect.indexOf('deploymentSystemAddresses(CONFIG)') <
    inspect.indexOf('knownSystemAddresses.some'));
});

test('audit fix: Pancake/WBNB pins match their source records', () => {
  // Chain 97 mirrors deployments/chapel.json exactly.
  const chapel = JSON.parse(readFileSync(
    new URL('../deployments/chapel.json', import.meta.url), 'utf8'));
  assert.equal(EXPECTED_PANCAKE_WIRING[97].pancakeFactory,
    chapel.pancakeFactory.toLowerCase());
  assert.equal(EXPECTED_PANCAKE_WIRING[97].wbnb,
    chapel.wbnb.toLowerCase());
  // Chain 56 copies the deploy script's canonical pins
  // (read-only reference; parsed, not transcribed twice).
  const deploy = readFileSync(
    new URL('../script/Deploy.s.sol', import.meta.url), 'utf8');
  const grab = (name) => {
    const m = deploy.match(
      new RegExp(`${name} = (0x[0-9a-fA-F]{40});`));
    assert.ok(m, `${name} pin not found in Deploy.s.sol`);
    return m[1].toLowerCase();
  };
  assert.equal(EXPECTED_PANCAKE_WIRING[56].pancakeFactory,
    grab('BSC_PANCAKE_FACTORY'));
  assert.equal(EXPECTED_PANCAKE_WIRING[56].wbnb, grab('BSC_WBNB'));
  // Only the two pinned chains exist; factory != WBNB per chain.
  assert.deepEqual(Object.keys(EXPECTED_PANCAKE_WIRING).sort(),
    ['56', '97']);
  for (const wiring of Object.values(EXPECTED_PANCAKE_WIRING)) {
    assert.notEqual(wiring.pancakeFactory, wiring.wbnb);
  }
});

test('pass 59: sanitizeLogText neutralizes log injection', () => {
  // Bidi override, zero-width, newline, tag char, variation
  // selector, control chars: all become spaces, one log line.
  const dirty = 'ok\u202eevil\u200bline\nnext\u{e0041}tag\ufe0f\u0007end';
  const clean = sanitizeLogText(dirty);
  assert.ok(!/[\u202e\u200b\n\u{e0041}\ufe0f\u0007]/u.test(clean));
  assert.match(clean, /^ok evil line next tag {2}end$/);
  // Cap after stripping; slice-before-strip bounds hostile input.
  assert.equal(sanitizeLogText('x'.repeat(5000)).length, 500);
  assert.equal(sanitizeLogText('x'.repeat(5000), 2000).length, 2000);
  // Nullish -> empty; non-strings stringified; lone surrogates
  // (incl. at the cap boundary) never survive.
  assert.equal(sanitizeLogText(null), '');
  assert.equal(sanitizeLogText(undefined), '');
  assert.equal(sanitizeLogText(42), '42');
  assert.ok(!/[\ud800-\udfff]/.test(sanitizeLogText('a\ud800b\udc00c')));
  assert.ok(!/[\ud800-\udfff]/.test(
    sanitizeLogText('x'.repeat(499) + '\ud83d\ude00')));
  // A throwing toString degrades to the type name, never throws.
  const hostile = { toString() { throw new Error('nope'); } };
  assert.equal(sanitizeLogText(hostile), 'object');
  assert.throws(() => sanitizeLogText('x', 0));
  assert.throws(() => sanitizeLogText('x', 10001));
  // Page wiring: both log() and fail() route through it.
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  assert.match(app, /sanitizeLogText\(msg, 2000\)/);
  assert.match(app, /sanitizeLogText\(msg \?\? 'unknown error'\)/);
});

test('pass 59: shared pending-tx storage codec, strict parse', () => {
  const account = '0x' + '11'.repeat(20);
  const hash = '0x' + 'cd'.repeat(32);
  const record = { chainId: 97, account, label: 'sell approve', hash };
  assert.equal(pendingTxStorageKey(97, account),
    `pqlaunch-pending-tx:97:${account}`);
  const text = serializePendingTxRecord(record);
  assert.deepEqual(parseStoredPendingTx(text, { chainId: 97, account }),
    { label: 'sell approve', hash, chainId: 97, account });
  // Nothing stored -> null (the only non-blocking parse result).
  assert.equal(parseStoredPendingTx(null, { chainId: 97, account }), null);
  assert.equal(parseStoredPendingTx(undefined, { chainId: 97, account }), null);
  // sentUnknown never persists; malformed records never serialize.
  for (const bad of [
    { ...record, sentUnknown: true },
    { ...record, label: 'Buy!' },
    { ...record, label: '' },
    { ...record, hash: '0x' + '00'.repeat(32) },
    { ...record, hash: '0x1234' },
    { ...record, chainId: 0 },
    { ...record, account: '0x1234' },
    null, 'buy',
  ]) {
    assert.throws(() => serializePendingTxRecord(bad),
      (e) => e.code === 'invalid_pending_tx_record', JSON.stringify(bad));
  }
  // Every stored malformation blocks (throws the coded error):
  // bad JSON, wrong version, extra/missing keys, another
  // chain/account under this key, non-canonical casing, bad
  // label/hash, oversized value, non-string.
  const parsed = JSON.parse(text);
  const malformed = [
    'not json', '', 'x'.repeat(513), 42, {},
    JSON.stringify({ ...parsed, v: 2 }),
    JSON.stringify({ ...parsed, extra: 1 }),
    JSON.stringify({ v: 1, chainId: 97, account, label: 'buy' }),
    JSON.stringify({ ...parsed, chainId: 56 }),
    JSON.stringify({ ...parsed, account: '0x' + '22'.repeat(20) }),
    JSON.stringify({ ...parsed, hash: hash.toUpperCase().replace('0X', '0x') }),
    JSON.stringify({ ...parsed, label: 'buy\u202e' }),
    JSON.stringify({ ...parsed, label: 'buy ' }),
    JSON.stringify({ ...parsed, hash: '0x' + '00'.repeat(32) }),
    JSON.stringify({ ...parsed, sentUnknown: true }),
  ];
  for (const raw of malformed) {
    assert.throws(
      () => parseStoredPendingTx(raw, { chainId: 97, account }),
      (e) => e.code === 'invalid_pending_tx_record',
      JSON.stringify(raw));
  }
  // A record stored for this account does not parse under
  // another account/chain expectation.
  assert.throws(() => parseStoredPendingTx(
    text, { chainId: 97, account: '0x' + '22'.repeat(20) }));
  assert.throws(() => parseStoredPendingTx(
    text, { chainId: 56, account }));
});

test('pass 59: deployment system set + creator collision guard', () => {
  const set = deploymentSystemAddresses(CONFIG);
  const addresses = set.map((e) => e.address);
  // Complete set: every pinned contract, helper, kernels,
  // precompile, burn address; lowercase and deduped.
  for (const field of [
    'launchpad', 'launchPermit', 'revenueTakeover', 'tokenFactory',
    'verifier', 'f1600Helper', 'distributorDeployer',
    'launchDeployer', 'demoToken', 'demoCurve',
  ]) {
    assert.ok(addresses.includes(CONFIG[field].toLowerCase()), field);
  }
  for (const kernel of verifierKernelAddresses(CONFIG.verifier)) {
    assert.ok(addresses.includes(kernel), kernel);
  }
  assert.ok(addresses.includes(
    '0x0000000000000000000000000000000000000071'));
  assert.ok(addresses.includes(
    '0x000000000000000000000000000000000000dead'));
  assert.equal(new Set(addresses).size, addresses.length);
  assert.ok(addresses.every((a) => a === a.toLowerCase()));
  // Missing/malformed required pins fail closed; helper absent
  // is tolerated (precompile-adapter verifier), present-but-bad
  // is not.
  assert.throws(() => deploymentSystemAddresses(
    { ...CONFIG, launchpad: undefined }));
  assert.throws(() => deploymentSystemAddresses(
    { ...CONFIG, f1600Helper: '0x1234' }));
  const { f1600Helper: _dropped, ...withoutHelper } = CONFIG;
  assert.ok(!deploymentSystemAddresses(withoutHelper)
    .some((e) => e.address === CONFIG.f1600Helper.toLowerCase()));
  // Creator collisions: config system, kernel, helper, burn,
  // chain system, precompile, zero — each with a label.
  assert.match(creatorCollisionLabel(CONFIG.launchpad, CONFIG), /launchpad/);
  assert.match(creatorCollisionLabel(CONFIG.f1600Helper, CONFIG), /F1600/);
  assert.match(creatorCollisionLabel(
    verifierKernelAddresses(CONFIG.verifier)[0], CONFIG), /kernel/);
  assert.match(creatorCollisionLabel(
    '0x000000000000000000000000000000000000dead', CONFIG), /burn/);
  assert.match(creatorCollisionLabel(
    '0x0000000000000000000000000000000000001004', CONFIG), /chain system/);
  assert.match(creatorCollisionLabel(
    '0x0000000000000000000000000000000000000071', CONFIG), /precompile/);
  assert.match(creatorCollisionLabel(
    '0x0000000000000000000000000000000000000002', CONFIG), /precompile/);
  assert.match(creatorCollisionLabel(
    '0x' + '00'.repeat(20), CONFIG), /zero/);
  // An ordinary wallet (incl. a platform-shaped one — policy
  // pending, not refused) passes; malformed creator throws.
  assert.equal(creatorCollisionLabel(LAUNCHER, CONFIG), null);
  assert.throws(() => creatorCollisionLabel('0x1234', CONFIG));
  assert.throws(() => creatorCollisionLabel(null, CONFIG));
  // Page wiring: guard after wiring verification, before the
  // permit POST (and before the form/permit request is built);
  // platform equality only warns.
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const launch = app.slice(
    app.indexOf('async function launch'),
    app.indexOf('function votingEndText'));
  assert.ok(launch.indexOf('await ensureWiringVerified()') <
    launch.indexOf('creatorCollisionLabel(account, CONFIG)'));
  assert.ok(launch.indexOf('creatorCollisionLabel(account, CONFIG)') <
    launch.indexOf('buildPermitRequest'));
  assert.ok(launch.indexOf('creatorCollisionLabel(account, CONFIG)') <
    launch.indexOf('/permits`,'));
  assert.match(launch, /creator is the platform address/);
});

test('pass 59: permit expiry decode failures skip recovery', () => {
  const now = 1893456000;
  const body = buildPermitRequest({
    launcher: LAUNCHER, name: 'Quantum Cat', symbol: 'QCAT',
    totalSupply: 10n ** 21n, metadataHash: HASH,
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
  // Too-soon (inside the margin) and too-far both carry the
  // distinct code the page branches on.
  for (const expiry of [now, now + 60, now + 25 * 3600 + 1]) {
    assert.throws(
      () => decodePermitIssueResponse(
        { ...good, permit: { ...good.permit, expiry } }, body, now),
      (e) => e.code === 'permit_expiry_out_of_range',
      `expiry ${expiry}`);
  }
  // Other decode failures keep the generic code (still
  // recovery triggers on the page).
  assert.throws(
    () => decodePermitIssueResponse(
      { ...good, signature: '0x1234' }, body, now),
    (e) => e.code === 'invalid_permit_response');
  // Page wiring: the expiry branch throws untagged, before the
  // recovery-tagging decode branch; still exactly three tagged
  // triggers (transport, 409, undecodable non-expiry).
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const launch = app.slice(
    app.indexOf('async function launch'),
    app.indexOf('function votingEndText'));
  assert.match(launch, /e\?\.code === 'permit_expiry_out_of_range'/);
  assert.ok(launch.indexOf('permit_expiry_out_of_range') <
    launch.indexOf('permit response could not be decoded'));
  assert.equal(
    (launch.match(/err\.permitRecoveryTrigger = true/g) ?? []).length, 3);
});

test('pass 59: multi-tab page wiring — locks, storage, context', () => {
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  // Web Locks around the whole action, refuse (not queue) when
  // another tab holds it, fallback where unsupported.
  assert.match(app, /navigator\.locks/);
  assert.match(app, /locks\.request\(\s*'pqlaunch-action', \{ ifAvailable: true \}/);
  assert.match(app, /another tab is running an action/);
  assert.match(app, /Web Locks unsupported/);
  assert.match(app, /runActionSerialized\(fn\)/);
  // Shared record re-read at assert entry, written by
  // guardedSend + launch, cleared only for the mined hash,
  // storage-unavailable degrades with a warning.
  const assertBody = app.slice(
    app.indexOf('async function assertNoPendingTx'),
    app.indexOf('// The only send path'));
  assert.match(assertBody, /const stored = readStoredPendingTx\(\);/);
  assert.ok(assertBody.indexOf('readStoredPendingTx()') <
    assertBody.indexOf('eth_getTransactionReceipt'));
  assert.match(assertBody, /clearStoredPendingTx\(record\.hash\)/);
  // Receipt-read failures name label + hash.
  assert.match(assertBody, /previous \$\{record\.label\} tx \$\{record\.hash\}: could not/);
  assert.match(app, /previous launch tx \$\{sentHash\}: could not/);
  assert.match(app, /localStorage unavailable; the pending-transaction/);
  assert.match(app, /window\.localStorage\.getItem/);
  assert.match(app, /window\.localStorage\.setItem/);
  assert.match(app, /window\.localStorage\.removeItem/);
  // sentUnknown is never written to storage: the only
  // writeStoredPendingTx call sites pass hash records.
  assert.equal((app.match(/writeStoredPendingTx\(pendingTx\)/g) ?? []).length, 2);
  assert.doesNotMatch(app, /serializePendingTxRecord\(\{[^}]*sentUnknown/s);
  // takeoverLoad verifies wiring (also in the entry list above).
  const load = app.slice(
    app.indexOf('async function takeoverLoad'),
    app.indexOf('function assertTakeoverSnapshotCurrent'));
  assert.match(load, /await ensureWiringVerified\(\);/);
  assert.ok(load.indexOf('ensureWiringVerified') <
    load.indexOf('pinnedHead()'));
  // taxRecipient selector pinned against cast sig.
  assert.equal(SELECTORS.taxRecipient, '0x737ea06e');
  assert.equal(encodeAddressGetter('taxRecipient'), SELECTORS.taxRecipient);
});
