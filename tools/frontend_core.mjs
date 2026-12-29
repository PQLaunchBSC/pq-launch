// Frontend core (item 4): dependency-free ABI encoding/decoding, decimal
// amount parsing, and slippage math for the launch / curve-trade UI.
//
// Why hand-rolled instead of ethers/viem: the rest of the off-chain stack
// is zero-dependency and auditable in-repo (see keccak.mjs), and the UI
// surface is small — launch, quote, buy, sell, approve. Everything here
// is pure and unit-tested; wallet/RPC transport stays in the page layer,
// which passes calldata hex to eth_call / eth_sendTransaction.
//
// Two contract facts the UI must not get wrong:
// 1. quoteBuy/quoteSell are caller-dependent (tax computed for
//    msg.sender). Quotes MUST be eth_call'ed with `from` set to the
//    connected buyer/seller, or the displayed net is wrong.
// 2. Launchpad.launch needs the full 38,112-byte authority public-key
//    blob as calldata. The permit API serves it at GET /authority-pk;
//    wherever it is fetched from, the page must check keccak256(blob)
//    against the hash pinned in LaunchPermit before use —
//    decodeAuthorityPkResponse / verifyAuthorityPk below. Hosting
//    need not be trusted.
import { keccak256, bytesToHex, hexToBytes } from './keccak.mjs';

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const UINT256_MAX = (1n << 256n) - 1n;

export class FrontendCoreError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'FrontendCoreError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new FrontendCoreError(code, message);
}

const utf8 = (s) => new TextEncoder().encode(s);

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

function word(value) {
  if (typeof value !== 'bigint' || value < 0n || value > UINT256_MAX) {
    fail('invalid_uint256', `not a uint256: ${value}`);
  }
  return hexToBytes('0x' + value.toString(16).padStart(64, '0'));
}

function addressWord(address) {
  if (typeof address !== 'string' || !ADDRESS_RE.test(address)) {
    fail('invalid_address', `not an address: ${address}`);
  }
  return word(BigInt(address));
}

function bytes32Word(value) {
  if (typeof value !== 'string' || !BYTES32_RE.test(value)) {
    fail('invalid_bytes32', `not bytes32: ${value}`);
  }
  return hexToBytes(value);
}

function dynamicBytes(bytes) {
  const pad = (32 - (bytes.length % 32)) % 32;
  return concat(word(BigInt(bytes.length)), bytes, new Uint8Array(pad));
}

function toBytes(value, what) {
  if (value instanceof Uint8Array) return value;
  if (typeof value === 'string' && /^0x(?:[0-9a-fA-F]{2})*$/.test(value)) {
    return hexToBytes(value);
  }
  fail('invalid_bytes', `${what} must be Uint8Array or 0x hex`);
}

/// 4-byte function selector for a canonical signature, as 0x hex.
export function selector(signature) {
  return bytesToHex(keccak256(utf8(signature)).slice(0, 4));
}

export const SELECTORS = Object.freeze({
  launch: selector(
    'launch(bytes,(string,string,uint256,address,bytes32),(address,bytes32,uint256,uint256),bytes)',
  ),
  quoteBuy: selector('quoteBuy(uint256)'),
  quoteSell: selector('quoteSell(uint256)'),
  buy: selector('buy(uint256)'),
  sell: selector('sell(uint256,uint256)'),
  approve: selector('approve(address,uint256)'),
  allowance: selector('allowance(address,address)'),
  balanceOf: selector('balanceOf(address)'),
  takeoverPropose: selector('propose(address,address)'),
  takeoverVote: selector('vote(uint256,bool,uint256)'),
  takeoverWithdraw: selector('withdraw(uint256)'),
  takeoverExecute: selector('execute(uint256)'),
  takeoverProposal: selector('proposals(uint256)'),
  takeoverLatest: selector('latestProposalOf(address)'),
  takeoverStatus: selector('status(uint256)'),
  takeoverPassed: selector('passed(uint256)'),
  takeoverForVotesNeeded: selector('forVotesNeeded(uint256)'),
  takeoverLockedOf: selector('lockedOf(uint256,address)'),
  takeoverVotedFor: selector('votedFor(uint256,address)'),
});

/// Launchpad.launch(authorityPk, params, permit, signature) calldata.
/// params: { name, symbol, totalSupply: bigint, creator, metadataHash }
/// permit: { launcher, launchParamsHash, nonce: bigint, expiry: bigint }
/// authorityPk / signature: Uint8Array or 0x hex. The Permit tuple is
/// fully static and encoded inline in the head (getting this wrong was
/// the Chapel E2E lesson: an offset there reverts with empty data).
export function encodeLaunch({ authorityPk, params, permit, signature }) {
  const pk = toBytes(authorityPk, 'authorityPk');
  const sig = toBytes(signature, 'signature');
  if (pk.length === 0) fail('invalid_bytes', 'authorityPk is empty');
  if (sig.length === 0) fail('invalid_bytes', 'signature is empty');
  if (typeof params?.name !== 'string' || params.name.length === 0) {
    fail('invalid_params', 'params.name required');
  }
  if (typeof params?.symbol !== 'string' || params.symbol.length === 0) {
    fail('invalid_params', 'params.symbol required');
  }

  const nameTail = dynamicBytes(utf8(params.name));
  const symbolTail = dynamicBytes(utf8(params.symbol));
  // LaunchParams head: two string offsets + supply + creator + hash.
  const paramsTail = concat(
    word(160n),
    word(BigInt(160 + nameTail.length)),
    word(params.totalSupply),
    addressWord(params.creator),
    bytes32Word(params.metadataHash),
    nameTail,
    symbolTail,
  );
  const permitInline = concat(
    addressWord(permit.launcher),
    bytes32Word(permit.launchParamsHash),
    word(permit.nonce),
    word(permit.expiry),
  );
  const pkTail = dynamicBytes(pk);
  const sigTail = dynamicBytes(sig);
  const headSize = 32 + 32 + permitInline.length + 32;
  const offPk = headSize;
  const offParams = offPk + pkTail.length;
  const offSig = offParams + paramsTail.length;
  return bytesToHex(
    concat(
      hexToBytes(SELECTORS.launch),
      word(BigInt(offPk)),
      word(BigInt(offParams)),
      permitInline,
      word(BigInt(offSig)),
      pkTail,
      paramsTail,
      sigTail,
    ),
  );
}

export function encodeQuoteBuy(bnbIn) {
  return SELECTORS.quoteBuy + bytesToHex(word(bnbIn)).slice(2);
}

export function encodeQuoteSell(grossIn) {
  return SELECTORS.quoteSell + bytesToHex(word(grossIn)).slice(2);
}

/// BondingCurve.buy(minNetOut), payable: send bnbIn as tx value.
export function encodeBuy(minNetOut) {
  return SELECTORS.buy + bytesToHex(word(minNetOut)).slice(2);
}

export function encodeSell(grossIn, minBnbOut) {
  return SELECTORS.sell + bytesToHex(concat(word(grossIn), word(minBnbOut))).slice(2);
}

export function encodeApprove(spender, amount) {
  return SELECTORS.approve + bytesToHex(concat(addressWord(spender), word(amount))).slice(2);
}

export function encodeAllowance(owner, spender) {
  return (
    SELECTORS.allowance +
    bytesToHex(concat(addressWord(owner), addressWord(spender))).slice(2)
  );
}

export function encodeBalanceOf(account) {
  return SELECTORS.balanceOf + bytesToHex(addressWord(account)).slice(2);
}

function decodeWords(hex, count, what) {
  const bytes = toBytes(hex, what);
  if (bytes.length !== count * 32) {
    fail('invalid_returndata', `${what}: expected ${count * 32} bytes, got ${bytes.length}`);
  }
  const words = [];
  for (let i = 0; i < count; i++) {
    words.push(BigInt(bytesToHex(bytes.slice(i * 32, i * 32 + 32))));
  }
  return words;
}

/// quoteBuy -> { effectiveIn, grossOut, netOut, refund } (all bigint).
/// refund > 0 means the buy hits graduation and the excess BNB returns.
export function decodeQuoteBuy(hex) {
  const [effectiveIn, grossOut, netOut, refund] = decodeWords(hex, 4, 'quoteBuy');
  return { effectiveIn, grossOut, netOut, refund };
}

/// quoteSell -> { netIn, bnbOut } (all bigint).
export function decodeQuoteSell(hex) {
  const [netIn, bnbOut] = decodeWords(hex, 2, 'quoteSell');
  return { netIn, bnbOut };
}

export function decodeUint256(hex) {
  return decodeWords(hex, 1, 'uint256')[0];
}

/// Slippage floor for buy/sell min-out: amount * (10000 - bps) / 10000,
/// floored. bps must be an integer in [0, 10000]; the UI should warn well
/// before the top of that range, but the math stays total.
export function applySlippageBps(amount, bps) {
  if (typeof amount !== 'bigint' || amount < 0n) {
    fail('invalid_amount', `amount must be a non-negative bigint: ${amount}`);
  }
  if (!Number.isInteger(bps) || bps < 0 || bps > 10000) {
    fail('invalid_slippage', `slippage bps out of range: ${bps}`);
  }
  return (amount * BigInt(10000 - bps)) / 10000n;
}

/// Parse a user-typed decimal amount into base units. Strict on purpose:
/// no sign, no exponent, no thousands separators, at most `decimals`
/// fractional digits — anything else is a typo the UI should surface,
/// not silently round.
export function parseUnits(text, decimals = 18) {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
    fail('invalid_decimals', `decimals out of range: ${decimals}`);
  }
  if (typeof text !== 'string' || !/^[0-9]+(\.[0-9]+)?$/.test(text.trim())) {
    fail('invalid_amount', `not a decimal amount: ${text}`);
  }
  const [whole, frac = ''] = text.trim().split('.');
  if (frac.length > decimals) {
    fail('invalid_amount', `more than ${decimals} fractional digits: ${text}`);
  }
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt(frac.padEnd(decimals, '0') || '0');
}

/// Format base units as a plain decimal string (trailing zeros trimmed).
export function formatUnits(value, decimals = 18) {
  if (typeof value !== 'bigint' || value < 0n) {
    fail('invalid_amount', `value must be a non-negative bigint: ${value}`);
  }
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
    fail('invalid_decimals', `decimals out of range: ${decimals}`);
  }
  const scale = 10n ** BigInt(decimals);
  const whole = value / scale;
  const frac = (value % scale).toString().padStart(decimals, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : `${whole}`;
}

/// Body for POST /permits (permit_api.mjs): exactly the accepted fields,
/// totalSupply as a decimal string, creator == launcher (Launchpad
/// enforces it on chain; anything else issues an unusable permit).
/// Metadata commitment for launches without hosted metadata yet:
/// keccak256 of the canonical launch description, domain-tagged.
/// The signer rejects a zero metadataHash (metadata must be pinned
/// before signing), so the page must never send zero — pass 12 found
/// it did, which would have made every launch fail at the API. When
/// real metadata hosting lands, hash that document instead; the
/// on-chain field is opaque either way.
export function deriveMetadataHash({ launcher, name, symbol, totalSupply }) {
  addressWord(launcher); // validates
  if (typeof totalSupply !== 'bigint' || totalSupply <= 0n) {
    fail('invalid_params', 'totalSupply must be a positive bigint');
  }
  const canonical = JSON.stringify({
    domain: 'PQLaunch metadata v1',
    launcher: launcher.toLowerCase(),
    name,
    symbol,
    totalSupply: totalSupply.toString(),
  });
  return bytesToHex(keccak256(utf8(canonical)));
}

export function buildPermitRequest({ launcher, name, symbol, totalSupply, metadataHash }) {
  addressWord(launcher); // validates
  bytes32Word(metadataHash);
  if (/^0x0{64}$/i.test(metadataHash)) {
    fail('invalid_params', 'metadataHash must not be zero (signer rejects it)');
  }
  if (typeof totalSupply !== 'bigint' || totalSupply <= 0n) {
    fail('invalid_params', 'totalSupply must be a positive bigint');
  }
  return {
    name,
    symbol,
    totalSupply: totalSupply.toString(),
    creator: launcher,
    launcher,
    metadataHash,
  };
}

/// True iff keccak256(authorityPk blob) equals the hash pinned on chain.
/// The blob is public data; this check is what makes untrusted hosting
/// (static file / CDN / IPFS) safe for it.
export function verifyAuthorityPk(authorityPk, expectedHash) {
  bytes32Word(expectedHash);
  const blob = toBytes(authorityPk, 'authorityPk');
  return bytesToHex(keccak256(blob)) === expectedHash.toLowerCase();
}

export const AUTHORITY_PK_BYTES = 38112;

/// ML-DSA-65 signature size; a permit signature of any other length
/// cannot verify on chain, so reject it before asking for a wallet tx.
export const PERMIT_SIGNATURE_BYTES = 3309;

function decimalBigInt(value, what) {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return BigInt(value);
  }
  if (typeof value === 'string' && /^[0-9]+$/.test(value)) return BigInt(value);
  fail('invalid_permit_response', `${what} must be a non-negative integer`);
}

/// Validate a POST /permits 201 response against the request the user
/// actually made. The permit API is not trusted to substitute params:
/// on chain the signature binds whatever params come back, so without
/// this check a compromised/misconfigured API could get the user to
/// sign a launch for a different name/supply/creator than they typed.
/// `expected` is the buildPermitRequest body; `nowSeconds` is injected
/// for tests. Returns normalized { params, permit, signature, logSeq }
/// with bigint supply/nonce/expiry, ready for encodeLaunch.
export function decodePermitIssueResponse(json, expected, nowSeconds) {
  if (json === null || typeof json !== 'object' || Array.isArray(json)) {
    fail('invalid_permit_response', 'permit response must be an object');
  }
  const { params, permit, signature, logSeq } = json;
  if (params === null || typeof params !== 'object' || Array.isArray(params)) {
    fail('invalid_permit_response', 'permit response params missing');
  }
  if (permit === null || typeof permit !== 'object' || Array.isArray(permit)) {
    fail('invalid_permit_response', 'permit response permit missing');
  }
  const sameAddress = (a, b) =>
    typeof a === 'string' && ADDRESS_RE.test(a) &&
    typeof b === 'string' && a.toLowerCase() === b.toLowerCase();
  if (params.name !== expected.name || params.symbol !== expected.symbol) {
    fail('invalid_permit_response', 'permit params name/symbol do not match the request');
  }
  if (decimalBigInt(params.totalSupply, 'params.totalSupply').toString() !==
      decimalBigInt(expected.totalSupply, 'expected.totalSupply').toString()) {
    fail('invalid_permit_response', 'permit params totalSupply does not match the request');
  }
  if (!sameAddress(params.creator, expected.creator) ||
      !sameAddress(params.launcher, expected.launcher) ||
      !sameAddress(permit.launcher, expected.launcher)) {
    fail('invalid_permit_response', 'permit creator/launcher do not match the request');
  }
  if (typeof params.metadataHash !== 'string' ||
      params.metadataHash.toLowerCase() !== String(expected.metadataHash).toLowerCase()) {
    fail('invalid_permit_response', 'permit metadataHash does not match the request');
  }
  bytes32Word(permit.launchParamsHash);
  if (/^0x0{64}$/i.test(permit.launchParamsHash)) {
    fail('invalid_permit_response', 'launchParamsHash is zero');
  }
  const nonce = decimalBigInt(permit.nonce, 'permit.nonce');
  const expiry = decimalBigInt(permit.expiry, 'permit.expiry');
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    fail('invalid_permit_response', 'nowSeconds must be a non-negative integer');
  }
  if (expiry <= BigInt(nowSeconds)) {
    fail('invalid_permit_response', 'permit is already expired');
  }
  const sig = toBytes(signature, 'signature');
  if (sig.length !== PERMIT_SIGNATURE_BYTES) {
    fail('invalid_permit_response',
      `signature must be ${PERMIT_SIGNATURE_BYTES} bytes, got ${sig.length}`);
  }
  if (!Number.isSafeInteger(logSeq) || logSeq < 0) {
    fail('invalid_permit_response', 'logSeq must be a non-negative integer');
  }
  return {
    params: {
      name: params.name,
      symbol: params.symbol,
      totalSupply: decimalBigInt(params.totalSupply, 'params.totalSupply'),
      creator: params.creator.toLowerCase(),
      metadataHash: params.metadataHash.toLowerCase(),
    },
    permit: {
      launcher: permit.launcher.toLowerCase(),
      launchParamsHash: permit.launchParamsHash.toLowerCase(),
      nonce,
      expiry,
    },
    signature: bytesToHex(sig),
    logSeq,
  };
}

/// Validate a GET /authority-pk response (permit_api.mjs) against the
/// hash pinned in LaunchPermit and return the blob bytes ready for
/// encodeLaunch. The response's own authorityPkHash field is never
/// trusted as the expected value — the caller supplies the on-chain
/// hash — but it must agree with it, so a response for a different
/// deployment (wrong chain/permit rotation) fails here instead of
/// reverting on chain. Throws FrontendCoreError on any mismatch.
export function decodeAuthorityPkResponse(json, expectedHash) {
  bytes32Word(expectedHash);
  if (json === null || typeof json !== 'object' || Array.isArray(json)) {
    fail('invalid_authority_pk', 'authority-pk response must be an object');
  }
  if (
    typeof json.authorityPkHash !== 'string' ||
    json.authorityPkHash.toLowerCase() !== expectedHash.toLowerCase()
  ) {
    fail('invalid_authority_pk', 'authorityPkHash does not match the pinned hash');
  }
  const blob = toBytes(json.authorityPk, 'authorityPk');
  if (blob.length !== AUTHORITY_PK_BYTES) {
    fail(
      'invalid_authority_pk',
      `authorityPk must be ${AUTHORITY_PK_BYTES} bytes, got ${blob.length}`,
    );
  }
  if (json.bytes !== undefined && json.bytes !== AUTHORITY_PK_BYTES) {
    fail('invalid_authority_pk', 'authorityPk byte count mismatch');
  }
  if (!verifyAuthorityPk(blob, expectedHash)) {
    fail('invalid_authority_pk', 'authorityPk does not hash to the pinned hash');
  }
  return blob;
}

// --- RevenueTakeover (community takeover of creator tax share) ---
// Pass bar (CC): FOR >= 35% of total supply AND FOR >= 2/3 of votes
// cast; 3-day lock voting, 48h timelock, 14-day execution window.
// Voting locks tokens in the takeover contract (approve first);
// switching sides is impossible on chain, so the UI must show the
// recorded side before letting a voter add weight.

function proposalIdWord(id) {
  if (typeof id !== 'bigint' || id <= 0n) {
    fail('invalid_proposal', `proposal id must be a positive bigint: ${id}`);
  }
  return word(id);
}

export function encodeTakeoverPropose(token, beneficiary) {
  return (
    SELECTORS.takeoverPropose +
    bytesToHex(concat(addressWord(token), addressWord(beneficiary))).slice(2)
  );
}

export function encodeTakeoverVote(id, support, amount) {
  if (typeof support !== 'boolean') fail('invalid_vote', 'support must be boolean');
  if (typeof amount !== 'bigint' || amount <= 0n) {
    fail('invalid_amount', `vote amount must be positive: ${amount}`);
  }
  return (
    SELECTORS.takeoverVote +
    bytesToHex(concat(proposalIdWord(id), word(support ? 1n : 0n), word(amount))).slice(2)
  );
}

export function encodeTakeoverWithdraw(id) {
  return SELECTORS.takeoverWithdraw + bytesToHex(proposalIdWord(id)).slice(2);
}

export function encodeTakeoverExecute(id) {
  return SELECTORS.takeoverExecute + bytesToHex(proposalIdWord(id)).slice(2);
}

export function encodeTakeoverProposal(id) {
  return SELECTORS.takeoverProposal + bytesToHex(proposalIdWord(id)).slice(2);
}

export function encodeTakeoverLatest(token) {
  return SELECTORS.takeoverLatest + bytesToHex(addressWord(token)).slice(2);
}

export function encodeTakeoverStatus(id) {
  return SELECTORS.takeoverStatus + bytesToHex(proposalIdWord(id)).slice(2);
}

export function encodeTakeoverPassed(id) {
  return SELECTORS.takeoverPassed + bytesToHex(proposalIdWord(id)).slice(2);
}

export function encodeTakeoverForVotesNeeded(id) {
  return SELECTORS.takeoverForVotesNeeded + bytesToHex(proposalIdWord(id)).slice(2);
}

export function encodeTakeoverLockedOf(id, voter) {
  return (
    SELECTORS.takeoverLockedOf +
    bytesToHex(concat(proposalIdWord(id), addressWord(voter))).slice(2)
  );
}

export function encodeTakeoverVotedFor(id, voter) {
  return (
    SELECTORS.takeoverVotedFor +
    bytesToHex(concat(proposalIdWord(id), addressWord(voter))).slice(2)
  );
}

function addressFromWord(value, what) {
  if (value >= 1n << 160n) fail('invalid_returndata', `${what}: address word has high bits set`);
  return '0x' + value.toString(16).padStart(40, '0');
}

function boolFromWord(value, what) {
  if (value !== 0n && value !== 1n) fail('invalid_returndata', `${what}: not a bool`);
  return value === 1n;
}

/// proposals(id) -> 9-word tuple. Strict: address padding, uint64
/// votingEnd, and bool executed are all range-checked so a wrong
/// contract / corrupted RPC answer fails instead of rendering.
export function decodeTakeoverProposal(hex) {
  const w = decodeWords(hex, 9, 'proposals');
  if (w[4] >= 1n << 64n) fail('invalid_returndata', 'proposals: votingEnd exceeds uint64');
  return {
    token: addressFromWord(w[0], 'proposals.token'),
    distributor: addressFromWord(w[1], 'proposals.distributor'),
    beneficiary: addressFromWord(w[2], 'proposals.beneficiary'),
    proposer: addressFromWord(w[3], 'proposals.proposer'),
    votingEnd: w[4],
    totalSupply: w[5],
    forVotes: w[6],
    againstVotes: w[7],
    executed: boolFromWord(w[8], 'proposals.executed'),
  };
}

export const TAKEOVER_STATUSES = Object.freeze([
  'Voting',
  'Timelock',
  'Executable',
  'Executed',
  'Failed',
  'Expired',
]);

export function decodeTakeoverStatus(hex) {
  const value = decodeUint256(hex);
  if (value >= BigInt(TAKEOVER_STATUSES.length)) {
    fail('invalid_returndata', `status out of range: ${value}`);
  }
  return TAKEOVER_STATUSES[Number(value)];
}

export function decodeBool(hex) {
  return boolFromWord(decodeUint256(hex), 'bool');
}

/// Mirror of the on-chain pass bar for display only — the contract's
/// passed()/status() remain authoritative. forVotesNeeded comes from
/// forVotesNeeded(id) (ceil(35% of supply snapshot)).
export function takeoverBarMet(forVotes, againstVotes, forVotesNeeded) {
  for (const v of [forVotes, againstVotes, forVotesNeeded]) {
    if (typeof v !== 'bigint' || v < 0n) fail('invalid_amount', `not a vote count: ${v}`);
  }
  return forVotes >= forVotesNeeded && forVotes >= 2n * againstVotes;
}

// --- Launched-token list (GET /tokens) ---
// The permit API serves the same fail-closed index the duplicate-name
// screen reads. The page still validates strictly: a response for a
// different deployment (chainId/permitAddress mismatch), malformed
// entries, or duplicate tokens/params hashes must render nothing
// rather than a listing that could point users at a copycat. Token
// name/symbol are attacker-controlled strings — the page must insert
// them via textContent, never innerHTML.

export function decodeTokenListResponse(json, { chainId, permitAddress } = {}) {
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    fail('invalid_token_list', 'expected chainId must be a positive integer');
  }
  if (typeof permitAddress !== 'string' || !ADDRESS_RE.test(permitAddress)) {
    fail('invalid_token_list', 'expected permitAddress must be an address');
  }
  if (json === null || typeof json !== 'object' || Array.isArray(json)) {
    fail('invalid_token_list', 'token list response must be an object');
  }
  if (json.chainId !== chainId) {
    fail('invalid_token_list', 'token list chainId does not match this deployment');
  }
  if (
    typeof json.permitAddress !== 'string' ||
    json.permitAddress.toLowerCase() !== permitAddress.toLowerCase()
  ) {
    fail('invalid_token_list', 'token list permitAddress does not match this deployment');
  }
  if (!Array.isArray(json.tokens)) {
    fail('invalid_token_list', 'token list tokens must be an array');
  }
  // Pass 12: bound the render work. The page builds one DOM node per
  // entry, so an unbounded list (or megabyte names) from a hostile /
  // misconfigured API is a tab-freeze; caps mirror the index's own
  // 256/64-char limits, count cap is far above early launch volume
  // (paginate the API before raising it).
  if (json.tokens.length > 5000) {
    fail('invalid_token_list', 'token list too large to render safely');
  }
  const DISPLAY_FORBIDDEN_RE =
    /[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]/u;
  const seenTokens = new Set();
  const seenParams = new Set();
  const tokens = json.tokens.map((t, i) => {
    const bad = (field) => fail('invalid_token_list', `tokens[${i}].${field} malformed`);
    if (t === null || typeof t !== 'object' || Array.isArray(t)) bad('entry');
    if (typeof t.name !== 'string' || t.name === '' ||
        [...t.name].length > 256 || DISPLAY_FORBIDDEN_RE.test(t.name)) bad('name');
    if (typeof t.symbol !== 'string' || t.symbol === '' ||
        [...t.symbol].length > 64 || DISPLAY_FORBIDDEN_RE.test(t.symbol)) bad('symbol');
    if (typeof t.token !== 'string' || !ADDRESS_RE.test(t.token)) bad('token');
    if (typeof t.creator !== 'string' || !ADDRESS_RE.test(t.creator)) bad('creator');
    if (typeof t.launchParamsHash !== 'string' || !BYTES32_RE.test(t.launchParamsHash)) {
      bad('launchParamsHash');
    }
    if (typeof t.nonce !== 'string' || !/^[0-9]+$/.test(t.nonce)) bad('nonce');
    if (typeof t.blockNumber !== 'string' || !/^[0-9]+$/.test(t.blockNumber)) {
      bad('blockNumber');
    }
    if (typeof t.transactionHash !== 'string' || !BYTES32_RE.test(t.transactionHash)) {
      bad('transactionHash');
    }
    const token = t.token.toLowerCase();
    const paramsHash = t.launchParamsHash.toLowerCase();
    if (seenTokens.has(token)) bad('token (duplicate)');
    if (seenParams.has(paramsHash)) bad('launchParamsHash (duplicate)');
    seenTokens.add(token);
    seenParams.add(paramsHash);
    return Object.freeze({
      name: t.name,
      symbol: t.symbol,
      token,
      creator: t.creator.toLowerCase(),
      launchParamsHash: paramsHash,
      nonce: t.nonce,
      blockNumber: t.blockNumber,
      transactionHash: t.transactionHash.toLowerCase(),
    });
  });
  return Object.freeze(tokens);
}
