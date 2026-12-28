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
//    blob as calldata. The permit API does not serve it yet; wherever it
//    is hosted (static file is fine), the page must check
//    keccak256(blob) against the hash pinned in LaunchPermit before use —
//    verifyAuthorityPk below. Hosting need not be trusted.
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
export function buildPermitRequest({ launcher, name, symbol, totalSupply, metadataHash }) {
  addressWord(launcher); // validates
  bytes32Word(metadataHash);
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
