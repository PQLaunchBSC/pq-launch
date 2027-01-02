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
const ZERO_ADDRESS = '0x' + '00'.repeat(20);
const ZERO_BYTES32 = '0x' + '00'.repeat(32);

/// Expanded ML-DSA-65 authority public-key blob size (pass 23: moved
/// up so encodeLaunch can pin it; the decoders below use it too).
export const AUTHORITY_PK_BYTES = 38112;

/// ML-DSA-65 signature size; a permit signature of any other length
/// cannot verify on chain, so reject it before asking for a wallet tx.
export const PERMIT_SIGNATURE_BYTES = 3309;

/// Smallest launchable total supply (pass 41; raised pass 54).
/// Launchpad/TokenFactory now enforce MIN_TOTAL_SUPPLY = 1e21
/// (1000 whole tokens): a dust supply's curve can never graduate,
/// so anything below reverts on chain. The builders/encoder/
/// decoder below must refuse it too, or the page applies for (and
/// could be handed) a permit whose launch must revert, burning
/// the rate-limit slot.
const MIN_TOTAL_SUPPLY = 10n ** 21n;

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

// Control / invisible / bidi characters that must never render in a
// token name or symbol. One definition for the issuance request and
// the token-list decoder (pass 28: pass 27 widened the set in
// buildPermitRequest but the list decoder kept its own older copy,
// so a hostile index entry carrying a bidi isolate / Arabic letter
// mark / line separator still rendered). Keep in sync with
// permit_request.mjs / permit_api.mjs.
// Pass 54: tag characters (U+E0000-E007F, invisible payload
// carriers), variation selectors (U+FE00-FE0F, invisible glyph
// modifiers) and interlinear annotation anchors (U+FFF9-FFFB)
// joined the set — a name could carry them to look identical to a
// real token while differing byte-wise, at issuance and in the list.
const FORBIDDEN_NAME_RE =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\u{e0000}-\u{e007f}]/u;

// Bounded echo of an untrusted value in an error message (pass 28):
// several validators interpolated the whole input, so a malformed
// megabyte address/chain-id/bigint landed verbatim in the error
// the page renders into the DOM.
function short(value) {
  // Pass 33: String() itself could throw (null-prototype object)
  // or fully convert a giant bigint before slicing; the error
  // path must never become the failure.
  if (typeof value === 'bigint' && (value >= 10n ** 100n || value <= -(10n ** 100n))) {
    return `${value < 0n ? '-' : ''}bigint (over 100 digits)`;
  }
  let text;
  try {
    text = String(value);
  } catch {
    return typeof value;
  }
  return text.length > 80 ? `${text.slice(0, 80)}... (${text.length} chars)` : text;
}

// Code-point cap without spreading an unbounded string first
// (pass 28, cf. the pass-17 state loader): [...value] on a pasted
// megabyte allocates a million-entry array before the cap can
// reject it. UTF-16 length > 2*max already proves > max code
// points, so the spread only ever runs on a bounded string.
function exceedsCodePoints(value, max) {
  return value.length > max * 2 || [...value].length > max;
}

/// Unpaired UTF-16 surrogate (pass 33, mirroring permit_request):
/// JSON can carry one, UTF-8 cannot encode it, so TextEncoder
/// would silently substitute U+FFFD and the name hashed/launched
/// would differ from the name typed.
function hasLoneSurrogate(value) {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/// Sanitize text for the page log (pass 59, extracted from the
/// page's fail()): wallet/RPC/API errors and user-typed names are
/// untrusted, and a bidi override / zero-width / tag character in
/// a log line can visually reorder it into a fake success message.
/// Slice before stripping so a megabyte error is not regex-scanned
/// whole; strip the full FORBIDDEN_NAME_RE set (newlines included,
/// so one message is always one log line) plus unpaired
/// surrogates, then cap. Nullish renders empty; non-strings are
/// stringified defensively (a throwing toString must not mask the
/// original error).
const LOG_SANITIZE_RE = new RegExp(FORBIDDEN_NAME_RE.source, 'gu');
const LONE_SURROGATE_RE =
  /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;
export function sanitizeLogText(value, maxLength = 500) {
  if (!Number.isInteger(maxLength) || maxLength < 1 || maxLength > 10000) {
    fail('invalid_params', `sanitizeLogText maxLength out of range: ${short(maxLength)}`);
  }
  if (value === null || value === undefined) return '';
  let text;
  try {
    text = String(value);
  } catch {
    return typeof value;
  }
  return text
    .slice(0, 2000)
    .replace(LOG_SANITIZE_RE, ' ')
    .replace(LONE_SURROGATE_RE, ' ')
    .slice(0, maxLength)
    // The cap slice itself can split a surrogate pair.
    .replace(LONE_SURROGATE_RE, ' ');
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
    fail('invalid_uint256', `not a uint256: ${short(value)}`);
  }
  return hexToBytes('0x' + value.toString(16).padStart(64, '0'));
}

/// EIP-55 checksum check (pass 51, mirroring permit_request.mjs
/// pass 13; kept local to avoid coupling the page codec to the
/// issuance policy module). All-lowercase / all-uppercase
/// addresses carry no checksum and are accepted as-is; a
/// mixed-case address claims a checksum, and a wrong one means a
/// transcription error — encoding it would point approve() /
/// vote() / a permit application at an address nobody meant,
/// with the typo invisible in the hex. Wallets and the pinned
/// config always emit valid checksums, so rejecting a bad one
/// only catches typos.
export function hasValidAddressChecksum(address) {
  if (typeof address !== 'string' || !ADDRESS_RE.test(address)) return false;
  const hex = address.slice(2);
  if (hex === hex.toLowerCase() || hex === hex.toUpperCase()) return true;
  const lower = hex.toLowerCase();
  const hash = bytesToHex(keccak256(utf8(lower))).slice(2);
  for (let i = 0; i < 40; i++) {
    if (/[a-f]/i.test(hex[i]) &&
        (parseInt(hash[i], 16) >= 8) !== (hex[i] === hex[i].toUpperCase())) {
      return false;
    }
  }
  return true;
}

function addressWord(address) {
  if (typeof address !== 'string' || !ADDRESS_RE.test(address)) {
    fail('invalid_address', `not an address: ${short(address)}`);
  }
  // Pass 51: the regex alone accepted a mixed-case address with
  // a broken EIP-55 checksum — exactly the shape a mistyped or
  // miscopied checksummed address takes — and encoded it as-is.
  if (!hasValidAddressChecksum(address)) {
    fail('invalid_address',
      `address has an invalid EIP-55 checksum (typo?): ${short(address)}`);
  }
  return word(BigInt(address));
}

function bytes32Word(value) {
  if (typeof value !== 'string' || !BYTES32_RE.test(value)) {
    fail('invalid_bytes32', `not bytes32: ${short(value)}`);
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
  // TextEncoder coerces non-strings (selector(null) hashed "null");
  // a canonical signature is a short string (pass 28). Pass 41:
  // whitespace/control characters and lone surrogates also hashed
  // silently — TextEncoder substitutes U+FFFD for a surrogate, so
  // the selector returned was for a different signature than the
  // one written, with no error at the typo site.
  if (typeof signature !== 'string' || signature.length === 0 || signature.length > 512 ||
      !/^[A-Za-z_$][A-Za-z0-9_$]*\(.*\)$/s.test(signature) ||
      /[\s\u0000-\u001f\u007f]/u.test(signature) || hasLoneSurrogate(signature)) {
    fail('invalid_params', 'selector signature must be a canonical function signature');
  }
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
  // Beneficiary inspection (pass 39): factory registry + the
  // reverse pointers other tokens' system contracts expose.
  distributorOf: selector('distributorOf(address)'),
  curveOf: selector('curveOf(address)'),
  pairOf: selector('pairOf(address)'),
  contractToken: selector('token()'),
  pairToken0: selector('token0()'),
  pairToken1: selector('token1()'),
  creatorBeneficiary: selector('creatorBeneficiary()'),
  factoryPlatform: selector('platform()'),
  factoryPancakeFactory: selector('pancakeFactory()'),
  factoryWbnb: selector('wbnb()'),
  factoryLpRecipient: selector('lpRecipient()'),
  factoryDistributorDeployer: selector('distributorDeployer()'),
  factoryLaunchDeployer: selector('launchDeployer()'),
  factoryLaunchpad: selector('launchpad()'),
  factoryTakeover: selector('takeover()'),
  // Pass 54: factory deployer() — see ADDRESS_GETTERS.
  factoryDeployer: selector('deployer()'),
  verifierF1600Helper: selector('f1600Helper()'),
  // Token-list chain verification (pass 55): Launchpad registry +
  // the token's own metadata getters.
  isLaunchedToken: selector('isLaunchedToken(address)'),
  tokenOf: selector('tokenOf(bytes32)'),
  tokenName: selector('name()'),
  tokenSymbol: selector('symbol()'),
  tokenCreator: selector('creator()'),
  // Pass 56: factory launch counter — the on-chain anchor for the
  // API list's claimed count (see loadTokens).
  factoryTokenCount: selector('tokenCount()'),
  // Curve reserve snapshot for quote cross-checks (pass 52).
  curveReserveBnb: selector('reserveBnb()'),
  curveReserveToken: selector('reserveToken()'),
  curveRealBnb: selector('realBnb()'),
  curveGraduationThreshold: selector('graduationThreshold()'),
  // Config-wiring verification: the pointer graph between the
  // pinned deployment contracts + the factory economics getters.
  // Getter names checked against src/: Launchpad.permitContract /
  // .factory, LaunchPermit.consumer / .authorityPkHash / .verifier,
  // TokenFactory.creatorShareBps / .virtualBnbReserve /
  // .graduationThreshold / .tokensForSaleBps / .lpRecipient /
  // .platform / .launchpad / .takeover / .distributorDeployer /
  // .launchDeployer / .curveOf, RevenueTakeover.factory,
  // TaxToken.curve / .factory.
  permitContract: selector('permitContract()'),
  permitConsumer: selector('consumer()'),
  permitAuthorityPkHash: selector('authorityPkHash()'),
  contractFactory: selector('factory()'),
  permitVerifier: selector('verifier()'),
  tokenCurve: selector('curve()'),
  // Pass 59: demo token tax recipient wiring check.
  taxRecipient: selector('taxRecipient()'),
  factoryCreatorShareBps: selector('creatorShareBps()'),
  factoryVirtualBnbReserve: selector('virtualBnbReserve()'),
  factoryTokensForSaleBps: selector('tokensForSaleBps()'),
});

/// Launchpad.launch(authorityPk, params, permit, signature) calldata.
/// params: { name, symbol, totalSupply: bigint, creator, metadataHash }
/// permit: { launcher, launchParamsHash, nonce: bigint, expiry: bigint }
/// authorityPk / signature: Uint8Array or 0x hex. The Permit tuple is
/// fully static and encoded inline in the head (getting this wrong was
/// the Chapel E2E lesson: an offset there reverts with empty data).
export function encodeLaunch(args) {
  const { authorityPk, params, permit, signature } = args ?? {};
  // Length-check hex strings before decoding them (pass 23): the
  // exact sizes are known, so a megabyte of hex must fail on its
  // length, not after a full decode (cf. decodeWords, pass 15).
  if (typeof authorityPk === 'string' &&
      authorityPk.length !== 2 + AUTHORITY_PK_BYTES * 2) {
    fail('invalid_bytes', `authorityPk must be ${AUTHORITY_PK_BYTES} bytes`);
  }
  if (typeof signature === 'string' &&
      signature.length !== 2 + PERMIT_SIGNATURE_BYTES * 2) {
    fail('invalid_bytes', `signature must be ${PERMIT_SIGNATURE_BYTES} bytes`);
  }
  const pk = toBytes(authorityPk, 'authorityPk');
  const sig = toBytes(signature, 'signature');
  // Pin the exact blob/signature sizes and the on-chain invariants
  // (pass 23): the decoders already enforce these, but the encoder
  // is the last line before the wallet — anything else builds
  // calldata guaranteed to revert (wrong pk hash / ML-DSA verify /
  // Launchpad's creator, supply, and params checks), and a hostile
  // RPC answering the simulate() preflight with fake success would
  // turn that into a gas-paying revert. Name/symbol caps mirror
  // the launched index (256/64): a longer pair could not even be
  // indexed or listed after launching.
  if (pk.length !== AUTHORITY_PK_BYTES) {
    fail('invalid_bytes', `authorityPk must be ${AUTHORITY_PK_BYTES} bytes, got ${pk.length}`);
  }
  if (sig.length !== PERMIT_SIGNATURE_BYTES) {
    fail('invalid_bytes', `signature must be ${PERMIT_SIGNATURE_BYTES} bytes, got ${sig.length}`);
  }
  // Pass 41: the contract caps are byte caps (name <= 256 B,
  // symbol <= 64 B, pass 38), so a multibyte name inside the
  // code-point cap (100 emoji = 400 B) still built calldata the
  // launch must revert; padded names the signer never issues
  // launched a token the index/listing then refuses to render.
  if (typeof params?.name !== 'string' || params.name.length === 0 ||
      exceedsCodePoints(params.name, 256) || utf8(params.name).length > 256 ||
      params.name !== params.name.trim() ||
      FORBIDDEN_NAME_RE.test(params.name) || hasLoneSurrogate(params.name)) {
    fail('invalid_params', 'params.name must be 1-256 bytes without padding or control/invisible characters');
  }
  if (typeof params?.symbol !== 'string' || params.symbol.length === 0 ||
      exceedsCodePoints(params.symbol, 64) || utf8(params.symbol).length > 64 ||
      params.symbol !== params.symbol.trim() ||
      FORBIDDEN_NAME_RE.test(params.symbol) || hasLoneSurrogate(params.symbol)) {
    fail('invalid_params', 'params.symbol must be 1-64 bytes without padding or control/invisible characters');
  }
  // Pass 33: supply above the 1e30 curve cap built calldata the
  // factory/curve must revert (buildPermitRequest already caps
  // it; the encoder is the last line before the wallet), and a
  // bidi/lone-surrogate name launched an unlistable token.
  // Pass 41: the floor too — supply below MIN_TOTAL_SUPPLY can
  // never launch (see its definition).
  if (typeof params.totalSupply !== 'bigint' || params.totalSupply < MIN_TOTAL_SUPPLY ||
      params.totalSupply > 10n ** 30n) {
    fail('invalid_params', 'params.totalSupply must be a bigint between 1e21 and the 1e30 cap');
  }
  addressWord(params.creator); // validates format
  addressWord(permit?.launcher);
  if (params.creator.toLowerCase() === ZERO_ADDRESS ||
      params.creator.toLowerCase() !== permit.launcher.toLowerCase()) {
    fail('invalid_params', 'params.creator must equal permit.launcher (Launchpad enforces it)');
  }
  bytes32Word(params.metadataHash);
  if (params.metadataHash.toLowerCase() === ZERO_BYTES32) {
    fail('invalid_params', 'params.metadataHash must not be zero');
  }
  bytes32Word(permit.launchParamsHash);
  if (permit.launchParamsHash.toLowerCase() === ZERO_BYTES32) {
    fail('invalid_params', 'permit.launchParamsHash must not be zero');
  }
  // Pass 52: recompute the params hash here too (the decoder has
  // since pass 33). A permit whose hash does not match its params
  // is a guaranteed on-chain revert; building its calldata only
  // pays gas under a fake-success simulation.
  if (launchParamsHashOf(params) !== permit.launchParamsHash.toLowerCase()) {
    fail('invalid_params', 'permit.launchParamsHash does not match params');
  }
  // Signer nonces start at 1 (permit_signer.mjs); nonce 0 is never
  // issued, so a permit carrying it did not come from the signer.
  if (typeof permit.nonce !== 'bigint' || permit.nonce < 1n) {
    fail('invalid_params', 'permit.nonce must be a positive bigint');
  }
  if (typeof permit.expiry !== 'bigint' || permit.expiry <= 0n) {
    fail('invalid_params', 'permit.expiry must be a positive bigint');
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
  // Pass 52: a zero min-out is no slippage protection at all;
  // slippageMinOut already refuses to produce one, and the
  // encoder is the last line before the wallet.
  if (typeof minNetOut !== 'bigint' || minNetOut <= 0n) {
    fail('invalid_amount', `buy min-out must be positive: ${short(minNetOut)}`);
  }
  return SELECTORS.buy + bytesToHex(word(minNetOut)).slice(2);
}

export function encodeSell(grossIn, minBnbOut) {
  // sell(0, ...) reverts ZeroAmount on chain (pass 28, same
  // guaranteed-revert class as pass 15/23); refuse locally.
  if (typeof grossIn !== 'bigint' || grossIn <= 0n) {
    fail('invalid_amount', `sell amount must be positive: ${short(grossIn)}`);
  }
  if (typeof minBnbOut !== 'bigint' || minBnbOut <= 0n) {
    fail('invalid_amount', `sell min-out must be positive: ${short(minBnbOut)}`);
  }
  return SELECTORS.sell + bytesToHex(concat(word(grossIn), word(minBnbOut))).slice(2);
}

export function encodeApprove(spender, amount) {
  addressWord(spender); // validates format
  // TaxToken.approve reverts ZeroAddress for a zero spender; an
  // approve(0, amount) built here could only pay gas to revert.
  // Amount 0 stays legal (allowance revoke).
  if (spender.toLowerCase() === ZERO_ADDRESS) {
    fail('invalid_address', 'approve spender must not be the zero address');
  }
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
  // Length-check the hex string before converting it: returndata is
  // untrusted, and a multi-megabyte answer must fail on its length,
  // not after a full hex decode (pass 15).
  if (typeof hex === 'string' && hex.length !== 2 + count * 64) {
    fail('invalid_returndata', `${what}: expected ${count * 32} bytes, got ${(hex.length - 2) / 2}`);
  }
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

/// Quote consistency (pass 14): the min-out sent on chain is derived
/// from the quote, so a wrong-chain / compromised RPC answer must not
/// silently shrink it (netOut ~0 would defeat slippage protection) or
/// invent amounts. These mirror BondingCurve.quoteBuy/quoteSell +
/// TaxToken's 1% floor tax exactly; exempt callers pay 0 tax, so tax
/// is bounded above, not pinned.
function quoteFields(q, fields, what) {
  // Type-check before comparing (pass 28): a missing/string field
  // made every comparison false or threw a raw TypeError, so
  // validateQuoteSell({ netIn: 100n }, 100n) passed with
  // bnbOut === undefined and the page derived a min-out from it.
  if (q === null || typeof q !== 'object') {
    fail('invalid_returndata', `${what}: quote missing`);
  }
  for (const field of fields) {
    if (typeof q[field] !== 'bigint' || q[field] < 0n || q[field] > UINT256_MAX) {
      fail('invalid_returndata', `${what}: ${field} is not a uint256`);
    }
  }
}

export function validateQuoteBuy(q, bnbIn) {
  if (typeof bnbIn !== 'bigint' || bnbIn <= 0n) {
    fail('invalid_amount', `bnbIn must be positive: ${short(bnbIn)}`);
  }
  quoteFields(q, ['effectiveIn', 'grossOut', 'netOut', 'refund'], 'quoteBuy');
  if (q.effectiveIn + q.refund !== bnbIn) {
    fail('invalid_returndata', 'quoteBuy: effectiveIn + refund != bnbIn');
  }
  if (q.netOut > q.grossOut) {
    fail('invalid_returndata', 'quoteBuy: netOut exceeds grossOut');
  }
  if (q.grossOut - q.netOut > q.grossOut / 100n) {
    fail('invalid_returndata', 'quoteBuy: implied tax exceeds 1%');
  }
  if (q.effectiveIn > 0n && q.grossOut === 0n) {
    fail('invalid_returndata', 'quoteBuy: zero tokens for positive input');
  }
  // Pass 41: the mirror image passed — effectiveIn 0 with a full
  // refund AND positive tokens out. No curve state quotes free
  // tokens plus a full refund; the page derived its min-out from
  // the invented output and sent a buy that could only revert
  // (or, against a fake-success simulation, pay gas to learn so).
  if (q.effectiveIn === 0n) {
    fail('invalid_returndata', 'quoteBuy: zero effective input');
  }
  if (q.netOut === 0n) {
    fail('invalid_returndata', 'quoteBuy: zero net output');
  }
  return q;
}

export function validateQuoteSell(q, grossIn) {
  if (typeof grossIn !== 'bigint' || grossIn <= 0n) {
    fail('invalid_amount', `grossIn must be positive: ${short(grossIn)}`);
  }
  quoteFields(q, ['netIn', 'bnbOut'], 'quoteSell');
  if (q.netIn > grossIn) {
    fail('invalid_returndata', 'quoteSell: netIn exceeds grossIn');
  }
  if (grossIn - q.netIn > grossIn / 100n) {
    fail('invalid_returndata', 'quoteSell: implied tax exceeds 1%');
  }
  if (q.netIn === 0n && q.bnbOut !== 0n) {
    fail('invalid_returndata', 'quoteSell: BNB out for zero net input');
  }
  // sell() reverts ZeroAmount on a zero payout (dust sale, or no real
  // BNB in the curve yet); surfacing it at quote time stops the page
  // sending an approve() first and leaving a live allowance behind
  // for a sale that can never execute (pass 16).
  if (q.bnbOut === 0n) {
    fail('zero_payout',
      'quoteSell: payout rounds to zero BNB (amount too small, or the curve holds no real BNB yet)');
  }
  return q;
}

/// Curve-reserve cross-check (pass 52, closing pass 51 finding 8's
/// remainder). validateQuoteBuy/Sell only check a quote against
/// itself, so a compromised RPC could invent any internally
/// consistent output — e.g. netOut shrunk 90% (min-out follows it
/// down, slippage protection defeated) or grossOut beyond the
/// tokens the curve holds. The page now reads the curve reserves
/// at the SAME block as the quote and recomputes the constant-
/// product output exactly as BondingCurve does; any mismatch
/// fails closed. A same-block snapshot is required: reads at
/// 'latest' straddling another trade would false-reject.
const CURVE_UINT_GETTERS = Object.freeze({
  reserveBnb: SELECTORS.curveReserveBnb,
  reserveToken: SELECTORS.curveReserveToken,
  realBnb: SELECTORS.curveRealBnb,
  graduationThreshold: SELECTORS.curveGraduationThreshold,
});

export function encodeCurveUintGetter(name) {
  if (typeof name !== 'string' || !Object.hasOwn(CURVE_UINT_GETTERS, name)) {
    fail('invalid_params', `unknown curve getter: ${short(name)}`);
  }
  return CURVE_UINT_GETTERS[name];
}

function curveReserves(reserves, what) {
  quoteFields(reserves,
    ['reserveBnb', 'reserveToken', 'realBnb', 'graduationThreshold'], what);
  if (reserves.reserveBnb === 0n || reserves.reserveToken === 0n ||
      reserves.graduationThreshold === 0n) {
    fail('invalid_returndata', `${what}: zero curve reserve/threshold`);
  }
  // quoteBuy/quoteSell revert once graduated (realBnb reached the
  // threshold); a quote alongside such reserves did not come from
  // this curve state.
  if (reserves.realBnb >= reserves.graduationThreshold) {
    fail('invalid_returndata', `${what}: curve already graduated`);
  }
  return reserves;
}

export function validateQuoteBuyAgainstReserves(q, bnbIn, reserves) {
  validateQuoteBuy(q, bnbIn);
  curveReserves(reserves, 'quoteBuy');
  const remaining = reserves.graduationThreshold - reserves.realBnb;
  const expectedEffective = bnbIn < remaining ? bnbIn : remaining;
  if (q.effectiveIn !== expectedEffective) {
    fail('invalid_returndata',
      'quoteBuy: effectiveIn does not match graduation headroom');
  }
  const expectedGross =
    reserves.reserveToken * q.effectiveIn / (reserves.reserveBnb + q.effectiveIn);
  if (q.grossOut !== expectedGross) {
    fail('invalid_returndata',
      'quoteBuy: grossOut does not match curve reserves');
  }
  return q;
}

export function validateQuoteSellAgainstReserves(q, grossIn, reserves) {
  validateQuoteSell(q, grossIn);
  curveReserves(reserves, 'quoteSell');
  let expected =
    reserves.reserveBnb * q.netIn / (reserves.reserveToken + q.netIn);
  if (expected > reserves.realBnb) expected = reserves.realBnb;
  if (q.bnbOut !== expected) {
    fail('invalid_returndata',
      'quoteSell: bnbOut does not match curve reserves');
  }
  return q;
}

/// Fresh-vs-displayed quote deviation gate (pass 52). Min-out is
/// derived from the FRESH quote at click time, so if the price
/// moved (or the RPC started lying) after the user read the
/// displayed quote, the trade they confirm is not the trade they
/// reviewed — slippage only bounds movement after the fresh
/// quote. When a displayed quote for the same input exists, a
/// fresh output deviating by more than max(1%, the user's own
/// slippage tolerance) must be re-confirmed: the page updates
/// the displayed quote and refuses this click. Deviation is
/// symmetric — a suddenly much BETTER quote is as much a sign of
/// a moved market / bad RPC as a worse one — and rounded up, so
/// a hair under the threshold cannot floor through.
export const QUOTE_DEVIATION_FLOOR_BPS = 100;

export function quoteDeviationBps(displayedOut, freshOut) {
  for (const [label, v] of [['displayedOut', displayedOut], ['freshOut', freshOut]]) {
    if (typeof v !== 'bigint' || v <= 0n || v > UINT256_MAX) {
      fail('invalid_amount', `${label} must be a positive bigint: ${short(v)}`);
    }
  }
  const diff = freshOut > displayedOut
    ? freshOut - displayedOut : displayedOut - freshOut;
  if (diff === 0n) return 0;
  const bps = (diff * 10000n + displayedOut - 1n) / displayedOut;
  return bps > 1000000n ? 1000000 : Number(bps);
}

export function assertQuoteWithinDeviation({ displayedOut, freshOut, slippageBps } = {}) {
  if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps > 10000) {
    fail('invalid_slippage', `slippage bps out of range: ${short(slippageBps)}`);
  }
  const deviationBps = quoteDeviationBps(displayedOut, freshOut);
  const thresholdBps = Math.max(QUOTE_DEVIATION_FLOOR_BPS, slippageBps);
  if (deviationBps > thresholdBps) {
    fail('quote_deviation',
      `quote moved ${(deviationBps / 100).toFixed(2)}% since it was displayed ` +
      `(limit ${(thresholdBps / 100).toFixed(2)}%)`);
  }
  return deviationBps;
}

/// Freshness of the pinned quote block (pass 53): quote +
/// reserves read at one block are self-consistent even when that
/// block is old, so a lagging wallet RPC priced min-out off stale
/// state while the reserve recomputation and deviation gate
/// (stale-vs-stale) both passed. Refuse a head whose timestamp is
/// far from the local clock; bounds are generous (BSC blocks are
/// sub-second, local clocks drift) and only catch a stuck RPC.
export const QUOTE_BLOCK_MAX_AGE_MS = 120_000;
export const QUOTE_BLOCK_MAX_FUTURE_MS = 60_000;
export function assertQuoteBlockFresh(block, nowMs, expectedBlockTag) {
  // Pass 54: the caller pinned reads to expectedBlockTag from
  // eth_blockNumber, but nothing checked the fetched block IS that
  // block — a confused/hostile RPC could answer eth_getBlockByNumber
  // with a fresh unrelated block while the pinned-tag reads priced
  // off old state (or vice versa). When a tag is given, the block's
  // own number must equal it exactly.
  if (expectedBlockTag !== undefined) {
    const num = block !== null && typeof block === 'object' ? block.number : null;
    if (typeof expectedBlockTag !== 'string' ||
        expectedBlockTag.length > 18 ||
        !/^0x[0-9a-fA-F]+$/.test(expectedBlockTag) ||
        typeof num !== 'string' || num.length > 18 ||
        !/^0x[0-9a-fA-F]+$/.test(num) ||
        BigInt(num) !== BigInt(expectedBlockTag)) {
      fail('invalid_wallet_response',
        'quote block number does not match the pinned block tag; refusing to quote');
    }
  }
  const ts = block !== null && typeof block === 'object' ? block.timestamp : null;
  if (typeof ts !== 'string' || ts.length > 18 || !/^0x[0-9a-fA-F]+$/.test(ts) ||
      typeof nowMs !== 'number' || !Number.isFinite(nowMs)) {
    fail('invalid_wallet_response', 'quote block timestamp malformed');
  }
  const blockMs = Number(BigInt(ts)) * 1000;
  if (!Number.isSafeInteger(blockMs) || blockMs <= 0) {
    fail('invalid_wallet_response', 'quote block timestamp out of range');
  }
  if (nowMs - blockMs > QUOTE_BLOCK_MAX_AGE_MS) {
    fail('stale_quote_block',
      `wallet RPC head is ${Math.round((nowMs - blockMs) / 1000)}s old; ` +
      'refusing to quote against stale state');
  }
  if (blockMs - nowMs > QUOTE_BLOCK_MAX_FUTURE_MS) {
    fail('stale_quote_block', 'wallet RPC head timestamp is in the future; refusing to quote');
  }
  return blockMs;
}

/// Validate a hex-quantity RPC answer (pass 53, for
/// eth_getTransactionCount): bounded length before BigInt, like
/// parseBlockTag but zero is a legitimate answer here.
export function parseHexQuantity(value, what = 'quantity') {
  if (typeof value !== 'string' || value.length > 18 ||
      !/^0x[0-9a-fA-F]+$/.test(value)) {
    fail('invalid_wallet_response', `${what} not a hex quantity: ${short(value)}`);
  }
  return BigInt(value);
}

/// Validate an eth_blockNumber answer into a block tag for a
/// consistent multi-read snapshot (pass 52). Same length-before-
/// BigInt discipline as parseWalletChainId; the tag is returned
/// normalized so it can go straight into eth_call params.
export function parseBlockTag(value) {
  if (typeof value !== 'string' || value.length > 18 ||
      !/^0x[0-9a-fA-F]+$/.test(value)) {
    fail('invalid_wallet_response', `eth_blockNumber not a hex quantity: ${short(value)}`);
  }
  const n = BigInt(value);
  if (n <= 0n || n > BigInt(Number.MAX_SAFE_INTEGER)) {
    fail('invalid_wallet_response', `eth_blockNumber out of range: ${short(value)}`);
  }
  return '0x' + n.toString(16);
}

// --- EIP-1193 wallet response validation (pass 14) ---
// Wallet answers are untrusted input like any RPC response: a
// malformed account/chain/tx-hash must fail in the page with a clear
// error, not crash on .toLowerCase, compare as NaN, or be logged as
// a sent transaction.

export function parseWalletChainId(value) {
  // Length before BigInt() (pass 23): a safe-integer chain id is at
  // most 16 hex digits; longer is malformed, not a big number to
  // parse first and range-check after.
  if (typeof value !== 'string' || value.length > 18 ||
      !/^0x[0-9a-fA-F]+$/.test(value)) {
    fail('invalid_wallet_response', `eth_chainId not a hex quantity: ${short(value)}`);
  }
  const id = BigInt(value);
  if (id <= 0n || id > BigInt(Number.MAX_SAFE_INTEGER)) {
    fail('invalid_wallet_response', `eth_chainId out of range: ${short(value)}`);
  }
  return Number(id);
}

export function validateWalletAccounts(value) {
  // Pass 41: the array was unbounded (a hostile wallet could hand
  // back 100k accounts to regex-check when the page needs the
  // first) and returned by reference, so the provider could
  // mutate it after validation. Cap it and return a frozen copy.
  if (!Array.isArray(value) || value.length === 0 || value.length > 100) {
    fail('invalid_wallet_response', 'wallet returned no account');
  }
  for (const a of value) {
    if (typeof a !== 'string' || !ADDRESS_RE.test(a) ||
        a.toLowerCase() === ZERO_ADDRESS) {
      fail('invalid_wallet_response', `wallet returned a malformed account: ${short(a)}`);
    }
  }
  return Object.freeze(value.slice());
}

export function validateTxHash(value) {
  // Pass 41: the zero hash is not a transaction; accepting it
  // logged a phantom send and left the receipt guard reading
  // 'pending' forever (cf. zero fields, pass 40).
  if (typeof value !== 'string' || !BYTES32_RE.test(value) ||
      value.toLowerCase() === ZERO_BYTES32) {
    fail('invalid_wallet_response',
      'wallet returned a malformed tx hash; the transaction may still have been sent — check the wallet before retrying');
  }
  return value.toLowerCase();
}

/// True iff an eth_sendTransaction error proves nothing was sent
/// (pass 56). EIP-1193 code 4001 is the user rejecting in the
/// wallet — the only send error with that guarantee. Internal /
/// transport errors (-32603, timeouts, disconnects) can surface
/// after the wallet already broadcast, so the page must treat
/// them like the malformed-hash case (txMayHaveBeenSent) instead
/// of inviting a blind retry that double-sends.
export function isWalletUserRejection(error) {
  if (error === null || typeof error !== 'object') return false;
  try {
    return error.code === 4001;
  } catch {
    // A throwing code getter proves nothing about the send;
    // unreadable is not a user rejection.
    return false;
  }
}

/// Tag an eth_sendTransaction failure as may-have-been-sent
/// (audit fix). The page used to assign txMayHaveBeenSent onto
/// the wallet's error object, which silently skipped string /
/// number rejections (bypassing the pending-tx guard) and threw
/// a masking TypeError on frozen error objects in strict mode.
/// Now: a 4001 user rejection returns untouched (proof nothing
/// was sent); every other failure returns a NEW Error carrying
/// txMayHaveBeenSent, preserving the original message and code
/// where present, with the original value as `cause`. The
/// wallet's object is never mutated. Callers throw the result.
export function wrapSendError(error) {
  if (isWalletUserRejection(error)) return error;
  let message = null;
  let code;
  let hasCode = false;
  if (typeof error === 'string' && error !== '') {
    message = error;
  } else if (typeof error === 'number' || typeof error === 'bigint' ||
      typeof error === 'boolean') {
    message = String(error);
  } else if (error !== null &&
      (typeof error === 'object' || typeof error === 'function')) {
    try {
      const raw = error.message;
      if (typeof raw === 'string' && raw !== '') message = raw;
      else if (typeof raw === 'number' || typeof raw === 'bigint' ||
          typeof raw === 'boolean') message = String(raw);
    } catch { /* unreadable message: fall through to generic */ }
    try {
      if (error.code !== undefined) {
        code = error.code;
        hasCode = true;
      }
    } catch { /* unreadable code: preserve nothing */ }
  }
  const wrapped = new Error(
    message ?? 'wallet send failed without an error message',
    { cause: error });
  wrapped.txMayHaveBeenSent = true;
  if (hasCode) wrapped.code = code;
  return wrapped;
}

/// Classify an eth_getTransactionReceipt answer for a tx this page
/// sent (pass 24). The launch flow caches its rate-limited permit
/// for retry after a wallet rejection; without a receipt check, a
/// second Launch click while the first launch tx was still pending
/// reused the same permit and sent a duplicate launch (one of the
/// two reverts NonceAlreadyUsed at the user's gas cost), because
/// the pre-send eth_call simulation reads `latest`, which does not
/// include the pending tx. Returns 'pending' | 'success' |
/// 'reverted'; anything malformed — including a receipt for a
/// different hash, which a confused/hostile wallet RPC could
/// substitute to unlock permit reuse — fails closed.
export function validateTxReceipt(value, expectedHash) {
  if (typeof expectedHash !== 'string' || !BYTES32_RE.test(expectedHash) ||
      expectedHash.toLowerCase() === ZERO_BYTES32) {
    fail('invalid_wallet_response', `expected tx hash malformed: ${short(expectedHash)}`);
  }
  if (value === null) return 'pending';
  if (typeof value !== 'object' || Array.isArray(value) ||
      typeof value.transactionHash !== 'string' ||
      value.transactionHash.toLowerCase() !== expectedHash.toLowerCase()) {
    fail('invalid_wallet_response',
      'wallet returned a malformed tx receipt; check the wallet before retrying');
  }
  // Pass 52: accept non-canonical zero-padded quantities ('0x01')
  // some RPCs emit; anything else still fails closed.
  if (typeof value.status === 'string' && /^0x0*1$/.test(value.status) &&
      value.status.length <= 10) return 'success';
  if (typeof value.status === 'string' && /^0x0+$/.test(value.status) &&
      value.status.length <= 10) return 'reverted';
  fail('invalid_wallet_response',
    'wallet returned a tx receipt without a 0x0/0x1 status; check the wallet before retrying');
}

/// Pending-transaction guard decision (pure; the page owns the
/// record and the receipt fetch). One in-memory slot covers every
/// non-launch send (buy / sell / takeover): without it, a second
/// click while the first tx is still pending — or after a send
/// whose outcome the wallet could not report — sends a duplicate
/// against state the pre-send simulation (reading `latest`) cannot
/// see, and the loser reverts at the user's gas cost (the launch
/// flow already had this guard via its permit cache; the other
/// flows did not). `record` is null, { label, hash }, or
/// { label, sentUnknown: true }; `receiptState` is the
/// validateTxReceipt verdict for record.hash, or null when no
/// receipt has been read yet. Returns null when nothing blocks
/// (no record, or the recorded tx mined — success or reverted,
/// either way its outcome is known and the slot may clear), else
/// a frozen { kind, message } the caller throws. A malformed
/// record blocks like sentUnknown: this page cannot prove what
/// was sent, so it must not send again until reloaded.
export function pendingTxBlock(record, receiptState = null) {
  if (record === null || record === undefined) return null;
  const label = typeof record?.label === 'string' &&
      record.label !== '' && record.label.length <= 64
    ? record.label
    : null;
  const hash = typeof record?.hash === 'string' &&
      BYTES32_RE.test(record.hash) &&
      record.hash.toLowerCase() !== ZERO_BYTES32
    ? record.hash.toLowerCase()
    : null;
  if (label === null || (hash === null && record.sentUnknown !== true) ||
      (hash !== null && record.sentUnknown === true)) {
    return Object.freeze({
      kind: 'sent-unknown',
      message:
        'a previous transaction send could not be tracked; check ' +
        'the wallet for a pending transaction before sending again ' +
        '(reload the page once you have confirmed none was sent)',
    });
  }
  if (record.sentUnknown === true) {
    return Object.freeze({
      kind: 'sent-unknown',
      message:
        `a previous ${label} send could not be tracked and may ` +
        'already have been broadcast; check the wallet for a ' +
        'pending transaction before sending again (reload the ' +
        'page once you have confirmed none was sent)',
    });
  }
  if (receiptState === 'success' || receiptState === 'reverted') {
    return null;
  }
  if (receiptState === null || receiptState === 'pending') {
    return Object.freeze({
      kind: 'pending',
      message:
        `previous ${label} tx ${hash} is still pending; wait for ` +
        'it to mine before sending another transaction (if you ' +
        'cancelled or replaced it in the wallet and it will ' +
        'never mine, reload the page once you have confirmed ' +
        'that in the wallet)',
    });
  }
  // A receipt state validateTxReceipt would never return: the
  // outcome is unproven, so block rather than clear the slot.
  return Object.freeze({
    kind: 'sent-unknown',
    message:
      `previous ${label} tx ${hash} has an unreadable receipt; ` +
      'check the wallet before sending again (reload the page ' +
      'once you have confirmed its outcome)',
  });
}

/// Shared pending-transaction record codec (pass 59). The
/// in-memory pendingTx slot only guards one tab: a second tab
/// (or a reload) saw no record and could double-send against a
/// pending tx the simulation cannot see. The page now persists
/// HASH records to localStorage keyed by {chainId, account} and
/// re-reads them at every assertNoPendingTx entry. Only hash
/// records persist — a sentUnknown outcome has no hash to check
/// a receipt against, and persisting it would strand every
/// future session until manual storage clearing, so it stays
/// in-memory (reload remains its exit, as before). The permit
/// signature is never persisted. Stored data is untrusted (any
/// script on the origin, a hand-edited value, a future format):
/// parsing is strict — exact key set, canonical lowercase
/// account/hash, label from the page's own label shape — and
/// anything malformed throws 'invalid_pending_tx_record' so the
/// caller BLOCKS instead of treating corruption as "nothing
/// pending" (fail closed, cf. pendingTxBlock).
const PENDING_TX_LABEL_RE = /^[a-z]+(?: [a-z]+)*$/;

function pendingTxIdentity(chainId, account) {
  if (!Number.isSafeInteger(chainId) || chainId <= 0 ||
      typeof account !== 'string' || !ADDRESS_RE.test(account) ||
      account.toLowerCase() === ZERO_ADDRESS ||
      !hasValidAddressChecksum(account)) {
    fail('invalid_pending_tx_record',
      'pending-tx record chainId/account malformed');
  }
  return { chainId, account: account.toLowerCase() };
}

export function pendingTxStorageKey(chainId, account) {
  const id = pendingTxIdentity(chainId, account);
  return `pqlaunch-pending-tx:${id.chainId}:${id.account}`;
}

export function serializePendingTxRecord(record) {
  if (record === null || typeof record !== 'object' ||
      Array.isArray(record) || record.sentUnknown === true) {
    fail('invalid_pending_tx_record',
      'only hash pending-tx records may be persisted');
  }
  const id = pendingTxIdentity(record.chainId, record.account);
  if (typeof record.label !== 'string' || record.label.length > 64 ||
      !PENDING_TX_LABEL_RE.test(record.label) ||
      typeof record.hash !== 'string' || !BYTES32_RE.test(record.hash) ||
      record.hash.toLowerCase() === ZERO_BYTES32) {
    fail('invalid_pending_tx_record', 'pending-tx record label/hash malformed');
  }
  return JSON.stringify({
    v: 1,
    chainId: id.chainId,
    account: id.account,
    label: record.label,
    hash: record.hash.toLowerCase(),
  });
}

/// Parse a stored record for exactly this {chainId, account}.
/// Returns null only when nothing is stored (null/undefined);
/// every other malformation — bad JSON, wrong version, extra or
/// missing keys, a record for another chain/account under this
/// key, non-canonical casing — throws so the caller blocks.
export function parseStoredPendingTx(raw, expected) {
  if (raw === null || raw === undefined) return null;
  const id = pendingTxIdentity(expected?.chainId, expected?.account);
  const bad = () => fail('invalid_pending_tx_record',
    'stored pending-transaction record is malformed; refusing to ' +
    'send until it is resolved (check the wallet for a pending ' +
    'transaction, then clear this site\'s storage if none exists)');
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 512) bad();
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    bad();
  }
  if (parsed === null || typeof parsed !== 'object' ||
      Array.isArray(parsed) ||
      Object.keys(parsed).sort().join(',') !==
        'account,chainId,hash,label,v' ||
      parsed.v !== 1 ||
      parsed.chainId !== id.chainId ||
      parsed.account !== id.account ||
      typeof parsed.label !== 'string' || parsed.label.length > 64 ||
      !PENDING_TX_LABEL_RE.test(parsed.label) ||
      typeof parsed.hash !== 'string' || !BYTES32_RE.test(parsed.hash) ||
      parsed.hash !== parsed.hash.toLowerCase() ||
      parsed.hash === ZERO_BYTES32) {
    bad();
  }
  return Object.freeze({
    label: parsed.label,
    hash: parsed.hash,
    chainId: parsed.chainId,
    account: parsed.account,
  });
}

/// Parse a user-typed takeover proposal id (pass 29). The page
/// used to BigInt() the raw field: a pasted megabyte of digits
/// converted first (~180 ms at 1M digits, growing quadratically)
/// and range-checked never — the encoder's uint256 check ran on
/// the converted value. Length-cap first (cf. parseUnits), then
/// strip leading zeros so only the significant digits convert.
export function parseProposalId(text) {
  if (typeof text !== 'string' || text.length > 128 ||
      !/^[0-9]+$/.test(text.trim())) {
    fail('invalid_proposal', `proposal id must be a number: ${short(text)}`);
  }
  const significant = text.trim().replace(/^0+/, '');
  if (significant === '') {
    fail('invalid_proposal', 'proposal id must be positive');
  }
  if (significant.length > 78) {
    fail('invalid_proposal', 'proposal id exceeds uint256');
  }
  const id = BigInt(significant);
  // Pass 52: 78 digits can still exceed uint256 (all 9s); refuse
  // here instead of inside the encoder.
  if (id > UINT256_MAX) {
    fail('invalid_proposal', 'proposal id exceeds uint256');
  }
  return id;
}

/// Render a permit-API error body ({ error: { code, message,
/// reasons? } }) for the page log (pass 29). The page used to
/// interpolate json.error directly — an object — so every refusal
/// read "permit refused: [object Object]" and the machine code
/// (live_permit_exists, rate_limited, ...) never reached the
/// user. Returns null for anything that is not that shape, so
/// callers fall back to the HTTP status; code/reasons are
/// shape-checked and the message bounded, since the body is
/// untrusted input rendered into the DOM.
/// Machine code of a permit-API error body, or null when the body
/// is not that shape. The page branches on exactly one code
/// (live_permit_exists triggers permit recovery), so the code is
/// shape-checked the same way formatApiError checks it before
/// rendering — a hostile body cannot smuggle a lookalike code in
/// through a differently-shaped field.
export function apiErrorCode(json) {
  const error = json?.error;
  if (error === null || typeof error !== 'object' || Array.isArray(error)) {
    return null;
  }
  if (typeof error.code !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/.test(error.code)) {
    return null;
  }
  return error.code;
}

export function formatApiError(json) {
  const error = json?.error;
  if (apiErrorCode(json) === null) {
    return null;
  }
  let text = error.code;
  // Pass 41: .every skips holes, so a sparse reasons array
  // rendered "(, bad_name)" — a refusal reason that was never
  // sent. Index loop, so holes fail the shape check.
  if (Array.isArray(error.reasons) && error.reasons.length > 0 &&
      error.reasons.length <= 8) {
    const reasons = [];
    let wellFormed = true;
    for (let i = 0; i < error.reasons.length; i++) {
      const r = error.reasons[i];
      if (typeof r !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/.test(r)) {
        wellFormed = false;
        break;
      }
      reasons.push(r);
    }
    if (wellFormed) text += ` (${reasons.join(', ')})`;
  }
  if (typeof error.message === 'string' && error.message !== '') {
    // Pass 33: length was bounded but content was not — a hostile
    // API could embed bidi/control characters that reorder the
    // page log line this renders into. Neutralize them (pass 59:
    // via the shared sanitizeLogText).
    const message = sanitizeLogText(error.message, 256);
    if (message.trim() !== '') text += `: ${message}`;
  }
  return text;
}

/// Slippage floor for buy/sell min-out: amount * (10000 - bps) / 10000,
/// floored. bps must be an integer in [0, 10000]; the UI should warn well
/// before the top of that range, but the math stays total.
export function applySlippageBps(amount, bps) {
  // Pass 41: amounts above uint256 returned a min-out word()
  // could only reject later; quote fields are already bounded.
  if (typeof amount !== 'bigint' || amount < 0n || amount > UINT256_MAX) {
    fail('invalid_amount', `amount must be a non-negative bigint: ${short(amount)}`);
  }
  if (!Number.isInteger(bps) || bps < 0 || bps > 10000) {
    fail('invalid_slippage', `slippage bps out of range: ${short(bps)}`);
  }
  return (amount * BigInt(10000 - bps)) / 10000n;
}

/// Min-out for an actual trade: applySlippageBps, but never zero for
/// a positive quote. Flooring a dust quote (1 wei out at 50%
/// slippage) to a zero min-out silently removes slippage protection
/// entirely; refuse the trade instead (pass 16).
export function slippageMinOut(amount, bps) {
  const minOut = applySlippageBps(amount, bps);
  if (amount > 0n && minOut === 0n) {
    fail('invalid_amount',
      'quoted output is too small for the chosen slippage (min-out would round to zero)');
  }
  return minOut;
}

/// Parse the slippage % field into bps. Strict like parseUnits: the
/// old Number() parse read '' as 0% and '0x10' as 16%, and silently
/// rounded '1.005' to 101 bps. At most two fractional digits (1 bp
/// resolution), capped at 50% as the page promises.
export function parseSlippageBps(text) {
  // Length cap before trim/regex (pass 29, cf. parseUnits): a
  // pasted megabyte of digits must fail on length, not after a
  // full scan + copy.
  if (typeof text !== 'string' || text.length > 128 ||
      !/^[0-9]+(\.[0-9]{1,2})?$/.test(text.trim())) {
    fail('invalid_slippage', `slippage must be a percentage like 1 or 0.5: ${short(text)}`);
  }
  const [whole, frac = ''] = text.trim().split('.');
  const bps = Number(whole) * 100 + Number(frac.padEnd(2, '0'));
  if (bps > 5000) fail('invalid_slippage', 'slippage must be 0-50 (%)');
  return bps;
}

/// Parse a user-typed decimal amount into base units. Strict on purpose:
/// no sign, no exponent, no thousands separators, at most `decimals`
/// fractional digits — anything else is a typo the UI should surface,
/// not silently round.
export function parseUnits(text, decimals = 18) {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
    fail('invalid_decimals', `decimals out of range: ${short(decimals)}`);
  }
  // Length cap before the regex/BigInt (pass 23): no legitimate
  // amount needs more than 128 characters (uint256 is 78 digits,
  // plus a fractional part), and a pasted megabyte of digits must
  // fail on length, not inside BigInt parsing.
  if (typeof text !== 'string' || text.length > 128 ||
      !/^[0-9]+(\.[0-9]+)?$/.test(text.trim())) {
    // Pass 41: String(text) threw raw on a null-prototype or
    // throwing-toString value; short() is the hardened echo.
    fail('invalid_amount', `not a decimal amount: ${short(text)}`);
  }
  const [whole, frac = ''] = text.trim().split('.');
  if (frac.length > decimals) {
    fail('invalid_amount', `more than ${decimals} fractional digits: ${short(text)}`);
  }
  const parsed = BigInt(whole) * 10n ** BigInt(decimals) +
    BigInt(frac.padEnd(decimals, '0') || '0');
  // A typed amount above uint256 is unencodable on chain (pass 28);
  // refuse here instead of returning a value word() rejects later
  // with a less obvious error.
  if (parsed > UINT256_MAX) {
    fail('invalid_amount', 'amount exceeds uint256');
  }
  return parsed;
}

/// Format base units as a plain decimal string (trailing zeros trimmed).
export function formatUnits(value, decimals = 18) {
  if (typeof value !== 'bigint' || value < 0n) {
    fail('invalid_amount', `value must be a non-negative bigint: ${short(value)}`);
  }
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
    fail('invalid_decimals', `decimals out of range: ${short(decimals)}`);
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
// Issuance name/symbol bounds, shared by deriveMetadataHash and
// buildPermitRequest (pass 28): the page evaluates
// deriveMetadataHash as an argument to buildPermitRequest, so the
// hash used to be computed over unvalidated input first — a pasted
// megabyte name took seconds of keccak before the cap rejected it,
// and a missing name silently hashed a canonical form with the
// field dropped (the pass-27 unencodable-digest class).
function validateIssuanceNameSymbol(name, symbol) {
  for (const [field, value, max] of [['name', name, 64], ['symbol', symbol, 16]]) {
    if (typeof value !== 'string') {
      fail('invalid_params', `${field} must be a non-empty string`);
    }
    // Length before trim (pass 33): trim() copied a pasted
    // megabyte before the cap could reject it.
    if (exceedsCodePoints(value, max)) {
      fail('invalid_params', `${field} exceeds ${max} characters`);
    }
    if (value.trim().length === 0) {
      fail('invalid_params', `${field} must be a non-empty string`);
    }
    if (value !== value.trim()) {
      fail('invalid_params', `${field} must not have leading/trailing whitespace`);
    }
    if (FORBIDDEN_NAME_RE.test(value)) {
      fail('invalid_params', `${field} contains control or invisible characters`);
    }
    // Pass 33: mirror the signer's lone-surrogate rejection
    // locally; previously the page hashed and applied for a
    // permit the API could only refuse.
    if (hasLoneSurrogate(value)) {
      fail('invalid_params', `${field} contains an unpaired surrogate (not valid Unicode)`);
    }
  }
}

export function deriveMetadataHash(args) {
  const { launcher, name, symbol, totalSupply } = args ?? {};
  addressWord(launcher); // validates format
  if (launcher.toLowerCase() === ZERO_ADDRESS) {
    fail('invalid_params', 'launcher must not be the zero address');
  }
  validateIssuanceNameSymbol(name, symbol);
  // Pass 41: below MIN_TOTAL_SUPPLY the launch can never succeed;
  // do not apply for a permit that only burns the rate-limit slot.
  if (typeof totalSupply !== 'bigint' || totalSupply < MIN_TOTAL_SUPPLY) {
    fail('invalid_params', 'totalSupply must be a bigint of at least 1e21 (1000 whole tokens)');
  }
  if (totalSupply > 10n ** 30n) {
    fail('invalid_params', 'totalSupply exceeds the 1e30 issuance cap');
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

export function buildPermitRequest(args) {
  const { launcher, name, symbol, totalSupply, metadataHash } = args ?? {};
  addressWord(launcher); // validates format
  // Pass 33: zero launcher built a request the signer must
  // refuse (deriveMetadataHash already rejected it; a direct
  // caller of this builder did not get the same check).
  if (launcher.toLowerCase() === ZERO_ADDRESS) {
    fail('invalid_params', 'launcher must not be the zero address');
  }
  // Mirror the signer's issuance bounds (permit_request.mjs POLICY)
  // locally, so a request the API would refuse fails in the page
  // before the authority-pk fetch and permit application instead of
  // after them (pass 16). Stricter-than-server is the safe direction
  // if the policy ever loosens.
  validateIssuanceNameSymbol(name, symbol);
  bytes32Word(metadataHash);
  if (/^0x0{64}$/i.test(metadataHash)) {
    fail('invalid_params', 'metadataHash must not be zero (signer rejects it)');
  }
  // Pass 41: below MIN_TOTAL_SUPPLY the launch can never succeed;
  // do not apply for a permit that only burns the rate-limit slot.
  if (typeof totalSupply !== 'bigint' || totalSupply < MIN_TOTAL_SUPPLY) {
    fail('invalid_params', 'totalSupply must be a bigint of at least 1e21 (1000 whole tokens)');
  }
  if (totalSupply > 10n ** 30n) {
    fail('invalid_params', 'totalSupply exceeds the 1e30 issuance cap');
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
  // Pin the exact blob size before decoding/hashing (pass 28, cf.
  // encodeLaunch pass 23): an unbounded hex string was fully
  // decoded and keccak'd (seconds at megabyte scale) to answer a
  // question whose only possible true input is 38,112 bytes.
  if (typeof authorityPk === 'string' &&
      authorityPk.length !== 2 + AUTHORITY_PK_BYTES * 2) {
    fail('invalid_bytes', `authorityPk must be ${AUTHORITY_PK_BYTES} bytes`);
  }
  const blob = toBytes(authorityPk, 'authorityPk');
  if (blob.length !== AUTHORITY_PK_BYTES) {
    fail('invalid_bytes', `authorityPk must be ${AUTHORITY_PK_BYTES} bytes, got ${blob.length}`);
  }
  return bytesToHex(keccak256(blob)) === expectedHash.toLowerCase();
}

/// Minimum permit lifetime the page will act on (pass 20). A permit
/// expiring in seconds can lapse between simulation, wallet
/// approval, and mining, reverting at the user's gas cost; the API
/// issues 24h permits, so this only trips on a misconfigured API,
/// clock skew, or a cached permit near the end of its life.
export const PERMIT_MIN_REMAINING_SECONDS = 600;

/// Maximum permit lifetime the page will act on (pass 52). The
/// signer issues 24h permits; a response claiming years of
/// validity came from a misconfigured/compromised API, and acting
/// on it would let the launcher launch long after the name-
/// reservation slot was released. 25h leaves clock-skew room.
export const PERMIT_MAX_REMAINING_SECONDS = 25 * 3600;

function decimalBigInt(value, what) {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return BigInt(value);
  }
  // Cap digits before BigInt() (pass 23): a hostile API could send
  // a megabyte of digits inside the page's 4 MiB fetch cap, and
  // BigInt parsing that is a tab-freeze; values above uint256 also
  // used to pass here and only fail later inside encodeLaunch.
  // 78 digits is the uint256 maximum width.
  if (typeof value === 'string' && /^[0-9]+$/.test(value) && value.length <= 78) {
    const parsed = BigInt(value);
    if (parsed <= UINT256_MAX) return parsed;
  }
  fail('invalid_permit_response', `${what} must be a uint256 decimal integer`);
}

/// Mirror of LaunchPermit.hashLaunchParams (permit_signer.mjs
/// launchParamsHash): string fields hashed first, then the five
/// words. Pass 33: the decoder never recomputed it, so a permit
/// whose launchParamsHash did not match its own params — a
/// guaranteed on-chain revert — passed page validation and was
/// only caught by the eth_call simulation, which a hostile RPC
/// can answer with fake success (the pass-23 threat model).
function launchParamsHashOf({ name, symbol, totalSupply, creator, metadataHash }) {
  return bytesToHex(keccak256(concat(
    keccak256(utf8(name)),
    keccak256(utf8(symbol)),
    word(totalSupply),
    addressWord(creator),
    bytes32Word(metadataHash),
  )));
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
  // Pass 33: a null/malformed expected (the caller's own request
  // body) threw a raw TypeError instead of a coded refusal.
  if (expected === null || typeof expected !== 'object' || Array.isArray(expected)) {
    fail('invalid_permit_response', 'expected request must be an object');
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
  const totalSupply = decimalBigInt(params.totalSupply, 'params.totalSupply');
  if (totalSupply !== decimalBigInt(expected.totalSupply, 'expected.totalSupply')) {
    fail('invalid_permit_response', 'permit params totalSupply does not match the request');
  }
  if (totalSupply < MIN_TOTAL_SUPPLY || totalSupply > 10n ** 30n) {
    fail('invalid_permit_response', 'permit params totalSupply outside the launchable range');
  }
  if (!sameAddress(params.creator, expected.creator) ||
      !sameAddress(params.launcher, expected.launcher) ||
      !sameAddress(permit.launcher, expected.launcher)) {
    fail('invalid_permit_response', 'permit creator/launcher do not match the request');
  }
  // Pass 41: String(expected.metadataHash) threw raw on a
  // null-prototype value instead of this coded refusal.
  if (typeof params.metadataHash !== 'string' ||
      typeof expected.metadataHash !== 'string' ||
      params.metadataHash.toLowerCase() !== expected.metadataHash.toLowerCase()) {
    fail('invalid_permit_response', 'permit metadataHash does not match the request');
  }
  bytes32Word(permit.launchParamsHash);
  if (/^0x0{64}$/i.test(permit.launchParamsHash)) {
    fail('invalid_permit_response', 'launchParamsHash is zero');
  }
  // Recompute the params hash from the params themselves
  // (pass 33): the signature binds launchParamsHash, and
  // Launchpad reverts unless it equals hashLaunchParams(params),
  // so a mismatch is a guaranteed-revert permit the page must
  // refuse before simulation, not after a fake-success RPC.
  if (typeof params.name !== 'string' || typeof params.symbol !== 'string' ||
      launchParamsHashOf({
        name: params.name,
        symbol: params.symbol,
        totalSupply,
        creator: params.creator,
        metadataHash: params.metadataHash,
      }) !== permit.launchParamsHash.toLowerCase()) {
    fail('invalid_permit_response', 'launchParamsHash does not match permit params');
  }
  const nonce = decimalBigInt(permit.nonce, 'permit.nonce');
  // Signer nonces start at 1; nonce 0 was never issued (pass 23).
  if (nonce < 1n) {
    fail('invalid_permit_response', 'permit.nonce must be positive (signer nonces start at 1)');
  }
  const expiry = decimalBigInt(permit.expiry, 'permit.expiry');
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    fail('invalid_permit_response', 'nowSeconds must be a non-negative integer');
  }
  // Pass 59: expiry-window failures carry a distinct code. The
  // page tags undecodable 201s for permit recovery, but recovery
  // returns this same permit — recovering an out-of-window expiry
  // only burns the recovery rate bucket and re-fails this check,
  // so the page must be able to tell these apart from a truly
  // undecodable body.
  if (expiry > BigInt(nowSeconds + PERMIT_MAX_REMAINING_SECONDS)) {
    fail(
      'permit_expiry_out_of_range',
      `permit expiry is more than ${PERMIT_MAX_REMAINING_SECONDS}s out; ` +
        'the signer issues 24h permits, so this did not come from it',
    );
  }
  if (expiry <= BigInt(nowSeconds + PERMIT_MIN_REMAINING_SECONDS)) {
    fail(
      'permit_expiry_out_of_range',
      `permit expires within ${PERMIT_MIN_REMAINING_SECONDS}s; refusing to race expiry`,
    );
  }
  if (typeof signature === 'string' &&
      signature.length !== 2 + PERMIT_SIGNATURE_BYTES * 2) {
    fail('invalid_permit_response',
      `signature must be ${PERMIT_SIGNATURE_BYTES} bytes of hex`);
  }
  const sig = toBytes(signature, 'signature');
  if (sig.length !== PERMIT_SIGNATURE_BYTES) {
    fail('invalid_permit_response',
      `signature must be ${PERMIT_SIGNATURE_BYTES} bytes, got ${sig.length}`);
  }
  // Log seqs start at 1 (IssuanceLog.append); 0 was never issued.
  if (!Number.isSafeInteger(logSeq) || logSeq < 1) {
    fail('invalid_permit_response', 'logSeq must be a positive integer');
  }
  return {
    params: {
      name: params.name,
      symbol: params.symbol,
      totalSupply,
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
  if (typeof json.authorityPk === 'string' &&
      json.authorityPk.length !== 2 + AUTHORITY_PK_BYTES * 2) {
    fail('invalid_authority_pk',
      `authorityPk must be ${AUTHORITY_PK_BYTES} bytes of hex`);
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

// --- Permit recovery typed data ---
//
// When POST /permits fails in transport, returns an undecodable
// 201, or refuses 409 live_permit_exists, a permit may already be
// issued for this launcher with its signature lost to this page.
// POST /permits/recover re-issues that same permit to whoever
// proves launcher ownership for the identical launch params —
// with a DISTINCT primary type (PermitRecovery), so a captured
// PermitRequest proof cannot be replayed as a recovery proof or
// vice versa, but the same fields and the same EIP-712 domain as
// the request proof (permit_ownership.mjs owns that builder; the
// domain name/version below mirror its OWNERSHIP_DOMAIN_*
// constants and are pinned against them in tests). The builder
// lives here, not in permit_ownership.mjs, because the page is
// its only caller; the API verifies with the same struct hash.

const PERMIT_RECOVERY_DOMAIN_NAME = 'PQLaunch Permit Request';
const PERMIT_RECOVERY_DOMAIN_VERSION = '1';
const PERMIT_RECOVERY_TYPE =
  'PermitRecovery(address launcher,string name,string symbol,uint256 totalSupply,address creator,bytes32 metadataHash,uint256 deadline)';

function normalizePermitRecoveryArgs(args) {
  if (args === null || typeof args !== 'object' || Array.isArray(args)) {
    fail('invalid_params', 'permit recovery arguments must be an object');
  }
  const { chainId, permitAddress, params, deadline } = args;
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    fail('invalid_params', 'chainId must be a positive integer');
  }
  addressWord(permitAddress); // format + EIP-55 checksum
  if (permitAddress.toLowerCase() === ZERO_ADDRESS) {
    fail('invalid_params', 'permitAddress must not be the zero address');
  }
  if (!Number.isSafeInteger(deadline) || deadline <= 0) {
    fail('invalid_params', 'deadline must be a positive integer (unix seconds)');
  }
  if (params === null || typeof params !== 'object' || Array.isArray(params)) {
    fail('invalid_params', 'params must be an object');
  }
  // Same issuance bounds as buildPermitRequest: asking the wallet
  // to sign a recovery for params the API must refuse wastes the
  // popup and, worse, could mask the original error behind a
  // recovery failure.
  validateIssuanceNameSymbol(params.name, params.symbol);
  addressWord(params.launcher);
  addressWord(params.creator);
  if (params.launcher.toLowerCase() === ZERO_ADDRESS ||
      params.creator.toLowerCase() !== params.launcher.toLowerCase()) {
    fail('invalid_params', 'creator must equal the non-zero launcher');
  }
  bytes32Word(params.metadataHash);
  if (/^0x0{64}$/i.test(params.metadataHash)) {
    fail('invalid_params', 'metadataHash must not be zero');
  }
  let totalSupply = params.totalSupply;
  if (typeof totalSupply === 'string') {
    if (totalSupply.length > 78 || !/^(0|[1-9][0-9]*)$/.test(totalSupply)) {
      fail('invalid_params', 'totalSupply must be a canonical decimal integer');
    }
    totalSupply = BigInt(totalSupply);
  }
  if (typeof totalSupply !== 'bigint' ||
      totalSupply < MIN_TOTAL_SUPPLY || totalSupply > 10n ** 30n) {
    fail('invalid_params', 'totalSupply outside the launchable range');
  }
  return {
    chainId,
    permitAddress: permitAddress.toLowerCase(),
    deadline,
    name: params.name,
    symbol: params.symbol,
    totalSupply,
    creator: params.creator.toLowerCase(),
    launcher: params.launcher.toLowerCase(),
    metadataHash: params.metadataHash.toLowerCase(),
  };
}

/// The EIP-712 digest the wallet signs for permit recovery, so
/// the page can recover the signer locally (recoverOwnershipSigner
/// in permit_ownership.mjs is generic ECDSA recovery) and refuse
/// a wrong-account signature before POSTing, exactly as it does
/// for the request proof.
export function permitRecoveryDigest(args) {
  const n = normalizePermitRecoveryArgs(args);
  const domainSeparator = keccak256(concat(
    keccak256(utf8(
      'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)')),
    keccak256(utf8(PERMIT_RECOVERY_DOMAIN_NAME)),
    keccak256(utf8(PERMIT_RECOVERY_DOMAIN_VERSION)),
    word(BigInt(n.chainId)),
    word(BigInt(n.permitAddress)),
  ));
  const structHash = keccak256(concat(
    keccak256(utf8(PERMIT_RECOVERY_TYPE)),
    word(BigInt(n.launcher)),
    keccak256(utf8(n.name)),
    keccak256(utf8(n.symbol)),
    word(n.totalSupply),
    word(BigInt(n.creator)),
    hexToBytes(n.metadataHash),
    word(BigInt(n.deadline)),
  ));
  return bytesToHex(keccak256(concat(
    new Uint8Array([0x19, 0x01]), domainSeparator, structHash)));
}

/// The eth_signTypedData_v4 payload for permit recovery: same
/// domain and fields as the PermitRequest proof, primary type
/// PermitRecovery. Field order matches PERMIT_RECOVERY_TYPE so
/// what the wallet displays is what is hashed.
export function permitRecoveryTypedData(args) {
  const n = normalizePermitRecoveryArgs(args);
  return {
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' },
        { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'verifyingContract', type: 'address' },
      ],
      PermitRecovery: [
        { name: 'launcher', type: 'address' },
        { name: 'name', type: 'string' },
        { name: 'symbol', type: 'string' },
        { name: 'totalSupply', type: 'uint256' },
        { name: 'creator', type: 'address' },
        { name: 'metadataHash', type: 'bytes32' },
        { name: 'deadline', type: 'uint256' },
      ],
    },
    primaryType: 'PermitRecovery',
    domain: {
      name: PERMIT_RECOVERY_DOMAIN_NAME,
      version: PERMIT_RECOVERY_DOMAIN_VERSION,
      chainId: n.chainId,
      verifyingContract: n.permitAddress,
    },
    message: {
      launcher: n.launcher,
      name: n.name,
      symbol: n.symbol,
      totalSupply: n.totalSupply.toString(),
      creator: n.creator,
      metadataHash: n.metadataHash,
      deadline: n.deadline,
    },
  };
}

// --- RevenueTakeover (community takeover of creator tax share) ---
// Pass bar (CC): FOR >= 35% of total supply AND FOR >= 2/3 of votes
// cast; 3-day lock voting, 48h timelock, 14-day execution window.
// Voting locks tokens in the takeover contract (approve first);
// switching sides is impossible on chain, so the UI must show the
// recorded side before letting a voter add weight.

function proposalIdWord(id) {
  if (typeof id !== 'bigint' || id <= 0n) {
    fail('invalid_proposal', `proposal id must be a positive bigint: ${short(id)}`);
  }
  return word(id);
}

export function encodeTakeoverPropose(token, beneficiary) {
  addressWord(token); // validates format
  addressWord(beneficiary);
  // propose() reverts ZeroAddress / InvalidParams for these; fail in
  // the page instead of asking the wallet for a doomed transaction.
  if (token.toLowerCase() === ZERO_ADDRESS || beneficiary.toLowerCase() === ZERO_ADDRESS) {
    fail('invalid_address', 'token and beneficiary must not be the zero address');
  }
  if (token.toLowerCase() === beneficiary.toLowerCase()) {
    fail('invalid_address', 'beneficiary must not be the token itself');
  }
  return (
    SELECTORS.takeoverPropose +
    bytesToHex(concat(addressWord(token), addressWord(beneficiary))).slice(2)
  );
}

export function encodeTakeoverVote(id, support, amount) {
  if (typeof support !== 'boolean') fail('invalid_vote', 'support must be boolean');
  if (typeof amount !== 'bigint' || amount <= 0n) {
    fail('invalid_amount', `vote amount must be positive: ${short(amount)}`);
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


export function encodeDistributorOf(token) {
  return SELECTORS.distributorOf + bytesToHex(addressWord(token)).slice(2);
}

export function encodeCurveOf(token) {
  return SELECTORS.curveOf + bytesToHex(addressWord(token)).slice(2);
}

export function encodePairOf(token) {
  return SELECTORS.pairOf + bytesToHex(addressWord(token)).slice(2);
}

const ADDRESS_GETTERS = Object.freeze({
  token: SELECTORS.contractToken,
  token0: SELECTORS.pairToken0,
  token1: SELECTORS.pairToken1,
  creatorBeneficiary: SELECTORS.creatorBeneficiary,
  platform: SELECTORS.factoryPlatform,
  pancakeFactory: SELECTORS.factoryPancakeFactory,
  wbnb: SELECTORS.factoryWbnb,
  lpRecipient: SELECTORS.factoryLpRecipient,
  distributorDeployer: SELECTORS.factoryDistributorDeployer,
  launchDeployer: SELECTORS.factoryLaunchDeployer,
  launchpad: SELECTORS.factoryLaunchpad,
  takeover: SELECTORS.factoryTakeover,
  // Pass 54: the factory's deployer was missing from beneficiary
  // inspection, so redirecting creator tax to the deployer (the
  // one address that wired the stack) classified as a plain EOA.
  deployer: SELECTORS.factoryDeployer,
  f1600Helper: SELECTORS.verifierF1600Helper,
  creator: SELECTORS.tokenCreator,
  // Config-wiring verification getters (see SELECTORS note).
  permitContract: SELECTORS.permitContract,
  consumer: SELECTORS.permitConsumer,
  factory: SELECTORS.contractFactory,
  verifier: SELECTORS.permitVerifier,
  curve: SELECTORS.tokenCurve,
  taxRecipient: SELECTORS.taxRecipient,
});

/// Calldata for a no-argument address getter used by beneficiary
/// inspection. Whitelisted names only: a typo must fail in the page,
/// not silently probe some other function.
export function encodeAddressGetter(name) {
  if (typeof name !== 'string' || !Object.hasOwn(ADDRESS_GETTERS, name)) {
    fail('invalid_params', `unknown address getter: ${short(name)}`);
  }
  return ADDRESS_GETTERS[name];
}

/// Strict one-word address returndata (registry lookups / getters).
export function decodeAddress(hex, what = 'address') {
  return addressFromWord(decodeWords(hex, 1, what)[0], what);
}

/// Strict one-word bytes32 returndata (authorityPkHash getter).
export function decodeBytes32(hex, what = 'bytes32') {
  return '0x' + decodeWords(hex, 1, what)[0].toString(16).padStart(64, '0');
}

const FACTORY_UINT_GETTERS = Object.freeze({
  creatorShareBps: SELECTORS.factoryCreatorShareBps,
  virtualBnbReserve: SELECTORS.factoryVirtualBnbReserve,
  // Same signature as the curve getter; one selector serves both.
  graduationThreshold: SELECTORS.curveGraduationThreshold,
  tokensForSaleBps: SELECTORS.factoryTokensForSaleBps,
});

/// Calldata for a no-argument factory economics getter.
/// Whitelisted names only, like encodeAddressGetter.
export function encodeFactoryUintGetter(name) {
  if (typeof name !== 'string' || !Object.hasOwn(FACTORY_UINT_GETTERS, name)) {
    fail('invalid_params', `unknown factory getter: ${short(name)}`);
  }
  return FACTORY_UINT_GETTERS[name];
}

/// True iff an optional beneficiary probe failed because the
/// probed contract reverted (pass 51). An EOA or unrelated
/// contract has no token()/token0(), so a revert is the expected
/// "not one of those" answer and the probe may degrade to null.
/// Anything else — RPC timeout, transport failure, malformed
/// returndata — is not evidence about the beneficiary: the page
/// used to catch-all those into null too, so a flaky RPC silently
/// classified a system contract as an unrecognized one (fail-open
/// in the pass-39 inspection). EIP-1193 code 3 is "execution
/// reverted"; some wallets surface only a message, so a bounded
/// slice of it is matched as well. Callers must decode outside
/// the try that uses this, so decode errors never degrade.
export function isOptionalProbeRevert(error) {
  if (error === null || typeof error !== 'object') return false;
  if (error.code === 3) return true;
  // Pass 52: anchored match. The old /revert/i substring accepted
  // transport errors that merely mention revert data ("internal
  // error: revert data unavailable"), downgrading the probe and
  // failing the pass-51 inspection open again.
  return typeof error.message === 'string' &&
    /^(execution reverted\b|vm exception while processing transaction: revert\b)/i
      .test(error.message.slice(0, 512));
}

/// Optional address-getter returndata (pass 52). An EOA answers
/// eth_call with success + empty returndata ('0x'), not a
/// revert — so optionalAddress's decode threw on every EOA
/// beneficiary and the takeover UI could never propose/vote-FOR/
/// execute to the most common beneficiary shape. Empty is a
/// definitive "no such getter" answer (like a revert); any
/// non-empty malformed returndata still fails closed. Chain
/// system addresses must be excluded before probing (see
/// chainSystemAddressLabel): precompiles also answer empty.
export function decodeOptionalAddress(hex, what = 'address') {
  if (hex === '0x') return null;
  return decodeAddress(hex, what);
}

/// BSC chain system contracts + precompiles (pass 52). These trap
/// creator tax like any system contract but are in no deployment
/// config: TokenHub (0x1004) answered the beneficiary probes
/// with reverts and classified as an unrecognized contract
/// (warn-only), and precompiles answer empty like an EOA. The
/// ranges are the BSC genesis system set (0x1000-0x1008, 0x2000)
/// plus the EVM precompiles and the ML-DSA precompile at 0x71;
/// the same set is blacklisted on chain where reachable.
export function chainSystemAddressLabel(address) {
  if (typeof address !== 'string' || !ADDRESS_RE.test(address)) return null;
  const n = BigInt(address);
  if (n >= 1n && n <= 0x0an) return 'an EVM precompile';
  if (n === 0x71n) return 'the ML-DSA precompile (0x71)';
  if ((n >= 0x1000n && n <= 0x1008n) || n === 0x2000n) {
    return 'a BSC chain system contract';
  }
  return null;
}

/// CREATE contract address for (deployer, nonce): the last 20
/// bytes of keccak256(rlp([deployer, nonce])). The payload is
/// at most 21 + 9 bytes (account nonces are uint64), so the RLP
/// list header is always a single byte. Nonce 0 encodes as the
/// empty string (0x80); 1..127 as itself; larger nonces as a
/// length-prefixed minimal big-endian string. Returns lowercase
/// 0x hex. Validated against Foundry `cast compute-address`
/// vectors in the tests.
export function deriveCreateAddress(deployer, nonce) {
  if (typeof deployer !== 'string' || !ADDRESS_RE.test(deployer) ||
      !hasValidAddressChecksum(deployer)) {
    fail('invalid_address', `not an address: ${short(deployer)}`);
  }
  let n;
  if (typeof nonce === 'bigint') n = nonce;
  else if (typeof nonce === 'number' && Number.isSafeInteger(nonce)) {
    n = BigInt(nonce);
  } else {
    fail('invalid_params', `nonce must be an integer: ${short(nonce)}`);
  }
  if (n < 0n || n >= 2n ** 64n) {
    fail('invalid_params', `nonce out of uint64 range: ${short(nonce)}`);
  }
  let nonceRlp;
  if (n === 0n) {
    nonceRlp = new Uint8Array([0x80]);
  } else if (n < 128n) {
    nonceRlp = new Uint8Array([Number(n)]);
  } else {
    const bytes = hexToBytes(
      '0x' + n.toString(16).padStart(
        n.toString(16).length + (n.toString(16).length % 2), '0'));
    nonceRlp = concat(new Uint8Array([0x80 + bytes.length]), bytes);
  }
  const payload = concat(
    new Uint8Array([0x94]), hexToBytes(deployer), nonceRlp);
  const rlp = concat(new Uint8Array([0xc0 + payload.length]), payload);
  return bytesToHex(keccak256(rlp).slice(12));
}

/// The ML-DSA verifier's two kernel contracts (audit fix): the
/// verifier deploys them by CREATE at its own nonces 1 and 2.
/// They have no rescue path, so creator tax redirected there
/// traps forever — but they appear in no deployment config, so
/// beneficiary inspection must derive and block them from the
/// pinned verifier address. Returns frozen [nonce1, nonce2]
/// lowercase addresses.
export function verifierKernelAddresses(verifier) {
  return Object.freeze([
    deriveCreateAddress(verifier, 1),
    deriveCreateAddress(verifier, 2),
  ]);
}

/// Every deployment system address known from config alone
/// (pass 59): the pinned contracts, the verifier's CREATE
/// kernels, the F1600 helper when pinned, the ML-DSA precompile,
/// and the LP burn address. One shared set for the launch
/// creator-collision guard, the token-list decoder input, and
/// beneficiary inspection's early block — the three used to
/// hand-maintain overlapping lists, and each was missing a
/// different member (kernels/helper/dead). Required config
/// fields fail closed when missing/malformed (a silently dropped
/// pin fails open); f1600Helper is validated when present and
/// skipped when absent (a precompile-adapter verifier has none —
/// verifyConfigWiring requires the pin for this deployment).
/// Returns frozen [{address, label}], lowercase, deduped.
const DEPLOYMENT_SYSTEM_FIELDS = Object.freeze([
  ['launchpad', 'the launchpad'],
  ['launchPermit', 'the launch permit contract'],
  ['revenueTakeover', 'the revenue takeover contract'],
  ['tokenFactory', 'the token factory'],
  ['verifier', 'the ML-DSA verifier'],
  ['distributorDeployer', 'the distributor deployer'],
  ['launchDeployer', 'the launch deployer'],
  ['demoToken', 'the demo token'],
  ['demoCurve', 'the demo bonding curve'],
]);

export function deploymentSystemAddresses(config) {
  if (config === null || typeof config !== 'object' || Array.isArray(config)) {
    fail('invalid_system_addresses', 'config must be an object');
  }
  const entries = [];
  const seen = new Set();
  const add = (address, label) => {
    const lower = address.toLowerCase();
    if (seen.has(lower)) return;
    seen.add(lower);
    entries.push(Object.freeze({ address: lower, label }));
  };
  const checkField = (field) => {
    const value = config[field];
    if (typeof value !== 'string' || !ADDRESS_RE.test(value) ||
        value.toLowerCase() === ZERO_ADDRESS ||
        !hasValidAddressChecksum(value)) {
      fail('invalid_system_addresses',
        `config.${field} is not a valid non-zero address`);
    }
    return value;
  };
  for (const [field, label] of DEPLOYMENT_SYSTEM_FIELDS) {
    add(checkField(field), label);
  }
  if (config.f1600Helper !== undefined) {
    add(checkField('f1600Helper'), 'the F1600 helper');
  }
  verifierKernelAddresses(config.verifier).forEach((address, i) => {
    add(address, `an ML-DSA verifier kernel contract (CREATE nonce ${i + 1})`);
  });
  add('0x0000000000000000000000000000000000000071',
    'the ML-DSA precompile (0x71)');
  add('0x000000000000000000000000000000000000dead',
    'the LP burn address (0x...dead)');
  return Object.freeze(entries);
}

/// Creator-collision label for the launch guard (pass 59), or
/// null when the creator is not a known system address. A
/// creator equal to a system contract / kernel / helper / chain
/// system address / burn address traps or leaks the creator tax
/// share from the first trade and cannot be a wallet the user
/// controls in the ordinary sense, so the page refuses before
/// applying for a permit. creator == platform is deliberately
/// NOT refused here (policy pending CC's decision; the page may
/// warn). A malformed creator throws instead of returning null:
/// "not recognized" must never read as "safe".
export function creatorCollisionLabel(creator, config) {
  if (typeof creator !== 'string' || !ADDRESS_RE.test(creator) ||
      !hasValidAddressChecksum(creator)) {
    fail('invalid_address', `creator is not an address: ${short(creator)}`);
  }
  const lower = creator.toLowerCase();
  if (lower === ZERO_ADDRESS) return 'the zero address';
  const chainLabel = chainSystemAddressLabel(lower);
  if (chainLabel) return chainLabel;
  for (const entry of deploymentSystemAddresses(config)) {
    if (entry.address === lower) return entry.label;
  }
  return null;
}

/// Classify a takeover beneficiary from on-chain probes (pass 39).
/// The contract blacklists this token's own system contracts, but it
/// cannot recognize *another* token's token/curve/distributor/pair:
/// redirecting the creator share there traps or leaks it just the
/// same, and the vote would look legitimate in the UI. The page can:
/// the factory registry names every launched token's distributor,
/// curve, and pair, and those contracts point back at their token,
/// so a beneficiary is identified only when the registry agrees —
/// a lookalike contract merely answering token() is not enough.
/// `knownSystemAddresses` is [{address, label}] for deployment
/// contracts and factory-config addresses (platform, WBNB, ...).
/// Returns frozen {kind: 'system'|'contract'|'eoa', label, blocking,
/// warning}. System beneficiaries block propose / vote-FOR / execute
/// in the page; an unrecognized contract (e.g. a multisig) only
/// warns, since receiving and moving tokens may be its whole job.
export function classifyTakeoverBeneficiary(args) {
  const {
    beneficiary,
    knownSystemAddresses = [],
    codePresent,
    currentBeneficiary = null,
    distributorForBeneficiary = null,
    beneficiaryToken = null,
    distributorForBeneficiaryToken = null,
    curveForBeneficiaryToken = null,
    pairForBeneficiaryToken = null,
    pairTokens = [],
    pairForPairTokens = [],
    beneficiaryNonce = null,
  } = args ?? {};
  const checkAddress = (value, what, { nullable = false } = {}) => {
    if (value === null && nullable) return null;
    if (typeof value !== 'string' || !ADDRESS_RE.test(value)) {
      fail('invalid_address', `${what} is not an address: ${short(value)}`);
    }
    return value.toLowerCase();
  };
  const bene = checkAddress(beneficiary, 'beneficiary');
  if (bene === ZERO_ADDRESS) {
    fail('invalid_address', 'beneficiary must not be the zero address');
  }
  if (typeof codePresent !== 'boolean') {
    fail('invalid_params', 'codePresent must be boolean');
  }
  if (!Array.isArray(knownSystemAddresses) || knownSystemAddresses.length > 64) {
    fail('invalid_params', 'knownSystemAddresses must be a short array');
  }
  const system = (label) => Object.freeze({
    kind: 'system',
    label,
    blocking: true,
    warning:
      `beneficiary is ${label}; creator tax sent there may be trapped ` +
      'or leaked, so this page will not propose, vote FOR, or execute it',
  });
  const chainLabel = chainSystemAddressLabel(bene);
  if (chainLabel) return system(chainLabel);
  for (const entry of knownSystemAddresses) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      fail('invalid_params', 'knownSystemAddresses entries must be objects');
    }
    const address = checkAddress(entry.address, 'knownSystemAddresses.address');
    // Pass 41: a zero entry was silently ignored — the system
    // address it was meant to pin was simply missing from the
    // block list, failing open. A lone-surrogate label rendered
    // into the warning as U+FFFD mush.
    if (address === ZERO_ADDRESS) {
      fail('invalid_params', 'knownSystemAddresses address must not be zero');
    }
    if (typeof entry.label !== 'string' || entry.label === '' ||
        entry.label.length > 80 || FORBIDDEN_NAME_RE.test(entry.label) ||
        hasLoneSurrogate(entry.label)) {
      fail('invalid_params', 'knownSystemAddresses label malformed');
    }
    if (address === bene) return system(entry.label);
  }
  const current = checkAddress(currentBeneficiary, 'currentBeneficiary', { nullable: true });
  // Pass 41: creatorBeneficiary() never returns zero on chain, so
  // a zero current beneficiary is a malformed mandatory probe,
  // not "not the current beneficiary" (null is the no-distributor
  // case). Refuse rather than classify on a lying read.
  if (current === ZERO_ADDRESS) {
    fail('invalid_address', 'currentBeneficiary must not be the zero address');
  }
  if (current !== null && current === bene) {
    return system('the current creator beneficiary (a no-op redirect)');
  }
  const distributor = checkAddress(
    distributorForBeneficiary, 'distributorForBeneficiary', { nullable: true });
  if (distributor !== null && distributor !== ZERO_ADDRESS) {
    return system('a launched token');
  }
  const pointedToken = checkAddress(beneficiaryToken, 'beneficiaryToken', { nullable: true });
  if (pointedToken !== null && pointedToken !== ZERO_ADDRESS) {
    const dist = checkAddress(
      distributorForBeneficiaryToken, 'distributorForBeneficiaryToken', { nullable: true });
    const curve = checkAddress(
      curveForBeneficiaryToken, 'curveForBeneficiaryToken', { nullable: true });
    const pair = checkAddress(
      pairForBeneficiaryToken, 'pairForBeneficiaryToken', { nullable: true });
    if (dist === bene) return system(`the tax distributor of token ${pointedToken}`);
    if (curve === bene) return system(`the bonding curve of token ${pointedToken}`);
    if (pair === bene) return system(`the trading pair of token ${pointedToken}`);
  }
  if (!Array.isArray(pairTokens) || pairTokens.length > 2 ||
      !Array.isArray(pairForPairTokens) || pairForPairTokens.length > 2 ||
      pairTokens.length !== pairForPairTokens.length) {
    fail('invalid_params', 'pairTokens/pairForPairTokens must be matching short arrays');
  }
  for (let i = 0; i < pairTokens.length; i++) {
    const token = checkAddress(pairTokens[i], `pairTokens[${i}]`, { nullable: true });
    const pair = checkAddress(pairForPairTokens[i], `pairForPairTokens[${i}]`, { nullable: true });
    if (token !== null && token !== ZERO_ADDRESS && pair === bene) {
      return system(`the trading pair of token ${token}`);
    }
  }
  if (codePresent) {
    return Object.freeze({
      kind: 'contract',
      label: 'an unrecognized contract',
      blocking: false,
      warning:
        'beneficiary is a contract this page does not recognize; ' +
        'verify it can receive and move the creator tax tokens before proceeding',
    });
  }
  // Pass 53: a codeless address that has also never sent a
  // transaction may be a predicted future contract address (the
  // next launch's curve/distributor CREATE is predictable); if a
  // contract later lands there, creator tax traps in it. A fresh
  // EOA trips this too, so warn-only, never blocking.
  if (beneficiaryNonce !== null &&
      (typeof beneficiaryNonce !== 'bigint' || beneficiaryNonce < 0n)) {
    fail('invalid_params', 'beneficiaryNonce must be a non-negative bigint or null');
  }
  if (beneficiaryNonce === 0n) {
    return Object.freeze({
      kind: 'eoa',
      label: 'an externally owned account',
      blocking: false,
      warning:
        'beneficiary has never sent a transaction; verify it is a ' +
        'real wallet and not a predicted future contract address, ' +
        'where creator tax would be trapped',
    });
  }
  return Object.freeze({ kind: 'eoa', label: 'an externally owned account', blocking: false, warning: null });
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
  // Pass 41: proposals(id) for a nonexistent id returns the zero
  // tuple, which decoded cleanly here and was only caught by the
  // snapshot validator downstream (cf. zero fields, pass 40). A
  // real proposal has non-zero token/distributor/beneficiary/
  // proposer, a voting end, and a supply snapshot.
  if (w[0] === 0n || w[1] === 0n || w[2] === 0n || w[3] === 0n ||
      w[4] === 0n || w[5] === 0n) {
    fail('invalid_returndata', 'proposals: zero field (nonexistent proposal?)');
  }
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
    // Pass 41: vote counts above uint256 cannot come from the
    // decoder/snapshot; refuse instead of reporting a met bar.
    if (typeof v !== 'bigint' || v < 0n || v > UINT256_MAX) {
      fail('invalid_amount', `not a vote count: ${short(v)}`);
    }
  }
  // needed == ceil(35% of a positive supply) is never zero on chain;
  // a zero here is a fabricated answer, not a met bar.
  if (forVotesNeeded === 0n) fail('invalid_amount', 'forVotesNeeded must be positive');
  return forVotes >= forVotesNeeded && forVotes >= 2n * againstVotes;
}

/// Cross-field consistency of one takeover snapshot (pass 15), the
/// takeover analogue of pass 14's quote validation: proposals(id),
/// status(id), forVotesNeeded(id) and lockedOf(id, account) are
/// separate eth_calls, and a wrong-chain / compromised RPC (or a
/// snapshot straddling a block boundary) must not render a proposal
/// that cannot exist on chain — above all not one whose token field
/// points the vote flow's approve() at a different token. Mirrors
/// RevenueTakeover exactly: needed = ceil(totalSupply * 3500 /
/// 10000), tallies are locked subsets of the supply snapshot,
/// executed <=> status Executed, Timelock/Executable/Expired/
/// Executed imply the bar was met, Failed implies it was not.
/// Returns whether the bar is met. Throws on any inconsistency; the
/// page should tell the user to reload rather than act on it.
export function validateTakeoverSnapshot(args) {
  const { proposal, status, needed, locked, blockTimestamp } = args ?? {};
  const bad = (why) => fail('invalid_returndata', `takeover snapshot inconsistent: ${why}; reload and retry`);
  if (proposal === null || typeof proposal !== 'object') bad('proposal missing');
  for (const field of ['token', 'distributor', 'beneficiary', 'proposer']) {
    if (typeof proposal[field] !== 'string' || !ADDRESS_RE.test(proposal[field])) {
      bad(`proposal.${field} is not an address`);
    }
    if (proposal[field].toLowerCase() === ZERO_ADDRESS) bad(`proposal.${field} is zero`);
  }
  if (proposal.beneficiary.toLowerCase() === proposal.token.toLowerCase() ||
      proposal.beneficiary.toLowerCase() === proposal.distributor.toLowerCase()) {
    bad('beneficiary equals token/distributor (propose() rejects this)');
  }
  // Pass 33: uint64/uint256 bounds — the decoder enforces them,
  // but a direct snapshot object with out-of-range bigints
  // rendered a proposal no chain state can carry.
  if (typeof proposal.votingEnd !== 'bigint' || proposal.votingEnd <= 0n ||
      proposal.votingEnd >= 1n << 64n) {
    bad('votingEnd is not a positive uint64');
  }
  if (typeof proposal.totalSupply !== 'bigint' || proposal.totalSupply <= 0n ||
      proposal.totalSupply > UINT256_MAX) {
    bad('totalSupply is not a positive uint256');
  }
  for (const field of ['forVotes', 'againstVotes']) {
    if (typeof proposal[field] !== 'bigint' || proposal[field] < 0n ||
        proposal[field] > UINT256_MAX) {
      bad(`proposal.${field} is not a vote count`);
    }
  }
  if (proposal.forVotes + proposal.againstVotes > proposal.totalSupply) {
    bad('forVotes + againstVotes exceeds totalSupply');
  }
  if (typeof needed !== 'bigint' ||
      needed !== (proposal.totalSupply * 3500n + 9999n) / 10000n) {
    bad('forVotesNeeded is not ceil(35% of totalSupply)');
  }
  if (typeof locked !== 'bigint' || locked < 0n ||
      locked > proposal.forVotes + proposal.againstVotes) {
    bad('lockedOf exceeds the vote tallies');
  }
  if (!TAKEOVER_STATUSES.includes(status)) bad(`unknown status ${short(status)}`);
  if (typeof proposal.executed !== 'boolean' ||
      proposal.executed !== (status === 'Executed')) {
    bad('executed flag disagrees with status');
  }
  const bar = takeoverBarMet(proposal.forVotes, proposal.againstVotes, needed);
  if (['Timelock', 'Executable', 'Expired', 'Executed'].includes(status) && !bar) {
    bad(`status ${status} but the pass bar is not met`);
  }
  if (status === 'Failed' && bar) bad('status Failed but the pass bar is met');
  // Pass 54: when the caller pinned every read to one block, its
  // timestamp must also produce exactly this status under
  // RevenueTakeover.status() (48h timelock, then a 14-day execution
  // window). Without it, a snapshot mixing a Voting-era proposal
  // with an Executable status (or the reverse) passed every check
  // above, because nothing tied status to votingEnd in time.
  if (blockTimestamp !== undefined) {
    if (typeof blockTimestamp !== 'bigint' || blockTimestamp <= 0n ||
        blockTimestamp >= 1n << 64n) {
      bad('blockTimestamp is not a positive uint64');
    }
    const executeAfter = proposal.votingEnd + 48n * 3600n;
    const expected = proposal.executed
      ? 'Executed'
      : blockTimestamp < proposal.votingEnd
        ? 'Voting'
        : !bar
          ? 'Failed'
          : blockTimestamp < executeAfter
            ? 'Timelock'
            : blockTimestamp > executeAfter + 14n * 24n * 3600n
              ? 'Expired'
              : 'Executable';
    if (status !== expected) {
      bad(`status ${status} disagrees with votingEnd at the pinned block time (expected ${expected})`);
    }
  }
  return bar;
}

/// Gate a takeover action on the loaded status before any wallet
/// transaction is requested (pass 15): voting on a closed proposal
/// used to send the approve() first and only then revert, leaving a
/// live allowance behind; withdraw during voting / with nothing
/// locked and execute during the timelock (passed() is already true
/// then) likewise sent guaranteed-revert transactions.
export function assertTakeoverAction(action, state) {
  const { status, locked } = state ?? {};
  // Unknown status must fail closed for every action (pass 28):
  // withdraw only excluded 'Voting', so a fabricated status string
  // passed the gate and the page would send the withdraw tx.
  if (!TAKEOVER_STATUSES.includes(status)) {
    fail('invalid_takeover_state', `unknown proposal status ${short(status)}; reload and retry`);
  }
  if (action === 'vote') {
    if (status !== 'Voting') {
      fail('invalid_takeover_state', `voting is not open (status ${status})`);
    }
  } else if (action === 'withdraw') {
    if (status === 'Voting') {
      fail('invalid_takeover_state', 'voting is still open; locked tokens unlock after it ends');
    }
    if (typeof locked !== 'bigint' || locked <= 0n) {
      fail('invalid_takeover_state', 'nothing locked in this proposal to withdraw');
    }
  } else if (action === 'execute') {
    if (status !== 'Executable') {
      fail('invalid_takeover_state',
        `proposal is not executable yet (status ${status}); execution needs the bar met, the 48h timelock over, and the window open`);
    }
  } else {
    fail('invalid_takeover_state', `unknown takeover action ${short(action)}`);
  }
}

/// The proposal the user reviewed must be the proposal acted on
/// (pass 51). vote/withdraw/execute re-load state before sending,
/// but the reload keys off the id/token input fields — so editing
/// the id box after loading (or picking a token via "Use for
/// takeover" and voting without loading) silently retargeted the
/// action at a different proposal than the one on screen, whose
/// beneficiary/status/lock the user never reviewed. The page must
/// call this with the displayed snapshot and the current field
/// values BEFORE reloading (the reload writes the resolved id
/// back into the field, erasing the evidence). No snapshot, an
/// unparseable or different id, or a non-empty token field naming
/// a different token all refuse and demand a fresh Load; an empty
/// token field carries no claim and is allowed. Returns the
/// snapshot on match.
export function assertTakeoverFieldsMatchSnapshot(snapshot, fields) {
  const reload =
    'load the proposal and review it before acting';
  if (snapshot === null || typeof snapshot !== 'object' ||
      typeof snapshot.id !== 'bigint' || snapshot.id <= 0n ||
      typeof snapshot.token !== 'string' || !ADDRESS_RE.test(snapshot.token)) {
    fail('invalid_takeover_state', `no takeover proposal loaded; ${reload}`);
  }
  const { idText, tokenText } = fields ?? {};
  let id = null;
  try {
    id = parseProposalId(idText);
  } catch {
    id = null; // unparseable id field: cannot match the snapshot
  }
  if (id !== snapshot.id) {
    fail('invalid_takeover_state',
      `proposal id field no longer matches the loaded proposal ` +
        `#${snapshot.id}; ${reload}`);
  }
  if (typeof tokenText !== 'string') {
    fail('invalid_takeover_state',
      `takeover token field is unreadable; ${reload}`);
  }
  const token = tokenText.trim();
  if (token !== '' && token.toLowerCase() !== snapshot.token.toLowerCase()) {
    fail('invalid_takeover_state',
      `takeover token field no longer matches the loaded proposal ` +
        `#${snapshot.id} (token ${snapshot.token}); ${reload}`);
  }
  return snapshot;
}

// --- Launched-token list (GET /tokens) ---
// The permit API serves the same fail-closed index the duplicate-name
// screen reads. The page still validates strictly: a response for a
// different deployment (chainId/permitAddress mismatch), malformed
// entries, or duplicate tokens/params hashes must render nothing
// rather than a listing that could point users at a copycat. Token
// name/symbol are attacker-controlled strings — the page must insert
// them via textContent, never innerHTML.

/// One page of GET /tokens (pass 18 pagination). `after`/`limit` are
/// the page the caller asked for; the response's count/nextAfter
/// must agree with them exactly — a hostile or misconfigured API
/// must not be able to loop the pager forever (nextAfter not
/// advancing), hide entries (short non-final page), or inflate the
/// total. Returns frozen { tokens, count, nextAfter }.
export function decodeTokenListResponse(json, options) {
  const {
    chainId, permitAddress, after = 0, limit = 500, systemAddresses = [],
  } = options ?? {};
  if (!Number.isSafeInteger(after) || after < 0) {
    fail('invalid_token_list', 'expected after must be a non-negative integer');
  }
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000) {
    fail('invalid_token_list', 'expected limit must be an integer in [1, 1000]');
  }
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    fail('invalid_token_list', 'expected chainId must be a positive integer');
  }
  if (typeof permitAddress !== 'string' || !ADDRESS_RE.test(permitAddress)) {
    fail('invalid_token_list', 'expected permitAddress must be an address');
  }
  // Pass 54: deployment system contracts (launchpad, factory,
  // takeover, demo curve, ...) can never be a launched token or its
  // creator, but only the permit contract was refused — a hostile
  // API could list the launchpad itself under a copycat name and
  // the "Use for takeover" flow would start from a system address.
  // The page passes its CONFIG-known set; malformed entries fail
  // closed rather than silently dropping a pinned address.
  if (!Array.isArray(systemAddresses) || systemAddresses.length > 64) {
    fail('invalid_token_list', 'expected systemAddresses must be a short array');
  }
  const systemSet = new Set([permitAddress.toLowerCase()]);
  for (const a of systemAddresses) {
    if (typeof a !== 'string' || !ADDRESS_RE.test(a) ||
        a.toLowerCase() === ZERO_ADDRESS) {
      fail('invalid_token_list', 'expected systemAddresses entries must be non-zero addresses');
    }
    systemSet.add(a.toLowerCase());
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
  // Pass 12/18: bound the render work. The page builds one DOM node
  // per entry, so an unbounded list (or megabyte names) from a
  // hostile / misconfigured API is a tab-freeze; name/symbol caps
  // mirror the index's own 256/64-char limits, and a page may never
  // exceed the limit that was asked for.
  if (json.tokens.length > limit) {
    fail('invalid_token_list', 'token list page exceeds requested limit');
  }
  if (!Number.isSafeInteger(json.count) || json.count < 0) {
    fail('invalid_token_list', 'token list count malformed');
  }
  const expectedLength =
    after >= json.count ? 0 : Math.min(limit, json.count - after);
  if (json.tokens.length !== expectedLength) {
    fail('invalid_token_list', 'token list page length disagrees with count');
  }
  const expectedNext =
    after + json.tokens.length < json.count ? after + json.tokens.length : null;
  if (json.nextAfter !== expectedNext) {
    fail('invalid_token_list', 'token list nextAfter disagrees with count');
  }
  // Density check (pass 29): .map skips holes, so a sparse
  // tokens array decoded to a sparse result whose holes later
  // threw a raw TypeError in collectTokenPages instead of this
  // decoder's malformed-list error. JSON.parse never produces
  // holes; direct callers can.
  for (let i = 0; i < json.tokens.length; i++) {
    if (!(i in json.tokens)) fail('invalid_token_list', `tokens[${i}] malformed`);
  }
  const seenTokens = new Set();
  const seenParams = new Set();
  const seenPairs = new Set();
  const tokens = json.tokens.map((t, i) => {
    const bad = (field) => fail('invalid_token_list', `tokens[${i}].${field} malformed`);
    if (t === null || typeof t !== 'object' || Array.isArray(t)) bad('entry');
    // Pass 33: padded / lone-surrogate names and zero
    // token/creator/hash fields rendered as a listing; the signer
    // never issues padded names and no launch produces zero
    // fields, so such an entry is not index output.
    // Pass 52: byte caps too — the contract caps name/symbol at
    // 256/64 BYTES (pass 41), so 100 emoji (400 B) inside the
    // code-point cap cannot be index output either. Encoding is
    // bounded: exceedsCodePoints already refused long strings.
    if (typeof t.name !== 'string' || t.name === '' ||
        exceedsCodePoints(t.name, 256) || utf8(t.name).length > 256 ||
        FORBIDDEN_NAME_RE.test(t.name) ||
        t.name !== t.name.trim() || hasLoneSurrogate(t.name)) bad('name');
    if (typeof t.symbol !== 'string' || t.symbol === '' ||
        exceedsCodePoints(t.symbol, 64) || utf8(t.symbol).length > 64 ||
        FORBIDDEN_NAME_RE.test(t.symbol) ||
        t.symbol !== t.symbol.trim() || hasLoneSurrogate(t.symbol)) bad('symbol');
    if (typeof t.token !== 'string' || !ADDRESS_RE.test(t.token) ||
        t.token.toLowerCase() === ZERO_ADDRESS) bad('token');
    if (typeof t.creator !== 'string' || !ADDRESS_RE.test(t.creator) ||
        t.creator.toLowerCase() === ZERO_ADDRESS) bad('creator');
    if (typeof t.launchParamsHash !== 'string' || !BYTES32_RE.test(t.launchParamsHash) ||
        t.launchParamsHash.toLowerCase() === ZERO_BYTES32) {
      bad('launchParamsHash');
    }
    // Canonical decimal with the reader's field-width caps (pass
    // 23): nonce is uint256 (<= 78 digits), blockNumber fits
    // uint64 (<= 20). Unbounded digit strings defeated the render
    // bound above — one entry could carry a megabyte of "nonce"
    // into the DOM — and leading zeros are a spelling the index
    // never produces.
    // Pass 54: no launch mines in block 0, so a zero blockNumber
    // is a fabricated entry. Nonce 0 is different (pass 56,
    // restoring the pass-23/41 ruling pass 54 contradicted): the
    // signer never issues it, but a nonce-0 launch is a real
    // on-chain state (stolen authority key / out-of-band
    // signature) that the index and API deliberately keep listed
    // and screened — refusing it here let one such token poison
    // the whole listing forever. Chain verification (pass 55)
    // binds the entry regardless of its nonce.
    if (typeof t.nonce !== 'string' || t.nonce.length > 78 ||
        !/^(0|[1-9][0-9]*)$/.test(t.nonce)) bad('nonce');
    if (typeof t.blockNumber !== 'string' || t.blockNumber.length > 20 ||
        !/^[1-9][0-9]*$/.test(t.blockNumber)) {
      bad('blockNumber');
    }
    if (typeof t.transactionHash !== 'string' || !BYTES32_RE.test(t.transactionHash) ||
        t.transactionHash.toLowerCase() === ZERO_BYTES32) {
      bad('transactionHash');
    }
    const token = t.token.toLowerCase();
    const paramsHash = t.launchParamsHash.toLowerCase();
    if (seenTokens.has(token)) bad('token (duplicate)');
    if (seenParams.has(paramsHash)) bad('launchParamsHash (duplicate)');
    // Pass 52: duplicate (name, symbol) identity — the screening
    // that prevents it at issuance makes a listed duplicate proof
    // the index is not ours, and the list renders name/symbol as
    // the identity a user picks by. Case-folded; full skeleton
    // matching stays the signer's job. A token/creator equal to
    // the permit contract is likewise impossible index output.
    const pair = `${t.name.toLowerCase()}\u0000${t.symbol.toLowerCase()}`;
    if (seenPairs.has(pair)) bad('name/symbol (duplicate)');
    // Pass 54: any known system address (permit contract included
    // via systemSet), and any BSC chain system / precompile
    // address, as token or creator is impossible index output.
    if (systemSet.has(token) || systemSet.has(t.creator.toLowerCase()) ||
        chainSystemAddressLabel(token) ||
        chainSystemAddressLabel(t.creator.toLowerCase())) {
      bad('token/creator (system address)');
    }
    seenTokens.add(token);
    seenParams.add(paramsHash);
    seenPairs.add(pair);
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
  return Object.freeze({
    tokens: Object.freeze(tokens),
    count: json.count,
    nextAfter: json.nextAfter,
  });
}

/// Page through GET /tokens via `fetchPage(after, limit) -> json`
/// until the index is exhausted or `maxTokens` entries are collected
/// (render cap). Cross-page duplicates and a count that changes
/// mid-walk (index grew/shrank between pages, so offsets no longer
/// mean the same entries) reject the whole listing rather than
/// rendering a set that never existed. `truncated` is explicit when
/// count exceeds the cap — the page must say so, never silently
/// hide the tail.
export async function collectTokenPages(fetchPage, options) {
  const {
    chainId, permitAddress, pageSize = 500, maxTokens = 5000,
    systemAddresses = [],
    // Pass 56: startAfter/expectedCount let collectLatestTokenPages
    // fetch the tail window of an ascending index and detect the
    // count moving between its probe and the window fetch.
    startAfter = 0, expectedCount = null,
  } = options ?? {};
  if (typeof fetchPage !== 'function') {
    fail('invalid_token_list', 'fetchPage must be a function');
  }
  if (!Number.isSafeInteger(maxTokens) || maxTokens < 1) {
    fail('invalid_token_list', 'maxTokens must be a positive integer');
  }
  if (!Number.isSafeInteger(startAfter) || startAfter < 0) {
    fail('invalid_token_list', 'startAfter must be a non-negative integer');
  }
  if (expectedCount !== null &&
      (!Number.isSafeInteger(expectedCount) || expectedCount < 0)) {
    fail('invalid_token_list', 'expectedCount must be a non-negative integer');
  }
  const tokens = [];
  const seenTokens = new Set();
  const seenParams = new Set();
  const seenPairs = new Set();
  let count = null;
  let after = startAfter;
  for (;;) {
    const page = decodeTokenListResponse(await fetchPage(after, pageSize), {
      chainId,
      permitAddress,
      after,
      limit: pageSize,
      // Pass 54: thread the system-address set into every page.
      systemAddresses,
    });
    if (count === null) {
      count = page.count;
      if (expectedCount !== null && count !== expectedCount) {
        fail('invalid_token_list',
          'token list count changed while paging; reload');
      }
    } else if (page.count !== count) {
      fail('invalid_token_list', 'token list count changed while paging; reload');
    }
    for (const t of page.tokens) {
      const pair = `${t.name.toLowerCase()}\u0000${t.symbol.toLowerCase()}`;
      if (seenTokens.has(t.token) || seenParams.has(t.launchParamsHash) ||
          seenPairs.has(pair)) {
        fail('invalid_token_list', 'duplicate token across pages');
      }
      seenTokens.add(t.token);
      seenParams.add(t.launchParamsHash);
      seenPairs.add(pair);
      if (tokens.length < maxTokens) tokens.push(t);
    }
    if (page.nextAfter === null || tokens.length >= maxTokens) break;
    after = page.nextAfter;
  }
  return Object.freeze({
    tokens: Object.freeze(tokens),
    count,
    truncated: count > tokens.length,
  });
}

/// Collect the LATEST `maxTokens` entries (pass 56). The index is
/// ascending by launch block, so collecting from offset 0 under
/// the pass-55 verification cap froze the listing on the oldest
/// 200 tokens forever once launch 201 landed — new tokens never
/// rendered and could not be picked for takeover. Probe the count
/// with a 1-entry page, then fetch the tail window. A launch
/// landing between probe and window fetch moves the count; retry
/// the probe once, then refuse (offsets would not mean the same
/// entries). `omitted` counts the older entries not collected.
export async function collectLatestTokenPages(fetchPage, options) {
  const {
    chainId, permitAddress, pageSize = 500, maxTokens = 5000,
    systemAddresses = [],
  } = options ?? {};
  if (typeof fetchPage !== 'function') {
    fail('invalid_token_list', 'fetchPage must be a function');
  }
  if (!Number.isSafeInteger(maxTokens) || maxTokens < 1) {
    fail('invalid_token_list', 'maxTokens must be a positive integer');
  }
  for (let attempt = 0; ; attempt++) {
    const probe = decodeTokenListResponse(await fetchPage(0, 1), {
      chainId, permitAddress, after: 0, limit: 1, systemAddresses,
    });
    if (probe.count === 0) {
      return Object.freeze({
        tokens: Object.freeze([]), count: 0, truncated: false, omitted: 0,
      });
    }
    const startAfter = Math.max(0, probe.count - maxTokens);
    try {
      const collected = await collectTokenPages(fetchPage, {
        chainId, permitAddress, pageSize, maxTokens, systemAddresses,
        startAfter, expectedCount: probe.count,
      });
      return Object.freeze({
        tokens: collected.tokens,
        count: collected.count,
        truncated: collected.count > collected.tokens.length,
        omitted: collected.count - collected.tokens.length,
      });
    } catch (e) {
      if (attempt === 0 && e?.code === 'invalid_token_list' &&
          /count changed/.test(e.message)) {
        continue;
      }
      throw e;
    }
  }
}

/// Most entries the page will chain-verify (and therefore render)
/// in one load (pass 55). Verification is 5 eth_calls per token;
/// the old 5,000-entry render cap would mean 25,000 wallet RPC
/// calls. Entries past the cap are reported as truncated, never
/// rendered unverified.
export const TOKEN_LIST_VERIFY_CAP = 200;

export function encodeIsLaunchedToken(token) {
  return SELECTORS.isLaunchedToken +
    bytesToHex(addressWord(token)).slice(2);
}

export function encodeTokenOf(launchParamsHash) {
  return SELECTORS.tokenOf +
    bytesToHex(bytes32Word(launchParamsHash)).slice(2);
}

/// Strict ABI `string` returndata (pass 55): canonical offset,
/// length within the contract's byte cap, exact padded length,
/// zero padding, valid UTF-8. Anything looser lets a hostile RPC
/// answer smuggle trailing bytes or a replacement-char name past
/// the equality check against the listed name.
export function decodeAbiString(hex, what = 'string', maxBytes = 256) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 4096) {
    fail('invalid_returndata', `${what}: bad byte cap`);
  }
  // Bound the hex before decoding (cf. decodeWords pass 15): a
  // canonical answer is 2 words + ceil(maxBytes/32) words at most.
  const maxHex = 2 + (64 + Math.ceil(maxBytes / 32) * 32) * 2;
  if (typeof hex !== 'string' || hex.length > maxHex || hex.length < 2 + 128) {
    fail('invalid_returndata', `${what}: not an ABI string`);
  }
  const bytes = toBytes(hex, what);
  const offset = BigInt(bytesToHex(bytes.slice(0, 32)));
  const length = BigInt(bytesToHex(bytes.slice(32, 64)));
  if (offset !== 32n || length > BigInt(maxBytes)) {
    fail('invalid_returndata', `${what}: non-canonical ABI string head`);
  }
  const len = Number(length);
  const padded = Math.ceil(len / 32) * 32;
  if (bytes.length !== 64 + padded) {
    fail('invalid_returndata', `${what}: ABI string length mismatch`);
  }
  for (let i = 64 + len; i < bytes.length; i++) {
    if (bytes[i] !== 0) {
      fail('invalid_returndata', `${what}: non-zero ABI string padding`);
    }
  }
  try {
    return new TextDecoder('utf-8', { fatal: true })
      .decode(bytes.slice(64, 64 + len));
  } catch {
    fail('invalid_returndata', `${what}: not valid UTF-8`);
  }
}

/// Chain-verify a decoded token list before rendering (pass 55,
/// closing the pass-53/54 residual). The API list is only an
/// assertion: a compromised or misconfigured permit API could
/// substitute a copycat address under a real name, and the strict
/// decoder cannot tell. For every entry, at one pinned block (the
/// caller's `call(to, data)` must pin it):
///   Launchpad.isLaunchedToken(token) == true
///   Launchpad.tokenOf(launchParamsHash) == token
///   token.name() / symbol() / creator() == listed values
/// tokenOf binds the entry to the exact permit parameters that
/// launched it, so even a genuinely launched token cannot be
/// relabelled with another launch's name/creator. Any mismatch,
/// malformed returndata, or RPC failure rejects the WHOLE list —
/// rendering the verified subset would silently hide the entry
/// the API lied about. Returns the verified count.
export async function verifyTokenListOnChain(tokens, call, options) {
  const { launchpad, concurrency = 4, pinnedBlock = null } = options ?? {};
  if (pinnedBlock !== null &&
      (typeof pinnedBlock !== 'bigint' || pinnedBlock < 0n)) {
    fail('invalid_token_list', 'pinnedBlock must be a non-negative bigint');
  }
  if (!Array.isArray(tokens) || tokens.length > TOKEN_LIST_VERIFY_CAP) {
    fail('invalid_token_list',
      `token list exceeds the ${TOKEN_LIST_VERIFY_CAP}-entry verification cap`);
  }
  if (typeof call !== 'function') {
    fail('invalid_token_list', 'call must be a function');
  }
  if (typeof launchpad !== 'string' || !ADDRESS_RE.test(launchpad) ||
      launchpad.toLowerCase() === ZERO_ADDRESS) {
    fail('invalid_token_list', 'launchpad must be a non-zero address');
  }
  if (!Number.isSafeInteger(concurrency) || concurrency < 1 || concurrency > 16) {
    fail('invalid_token_list', 'concurrency must be an integer in [1, 16]');
  }
  const launchpadAddr = launchpad.toLowerCase();
  // Re-validate entry shape: this is exported, so a caller could
  // hand it undecoded API JSON and skip the decoder's checks.
  // Pass 56: mirror the decoder's entry rules (zero fields,
  // forbidden/padded/over-cap names, duplicates, canonical
  // nonce/blockNumber/txHash) — the pass-55 shape check let a
  // duplicated bidi-carrying entry "verify" twice, so the
  // exported contract did not match this comment.
  const seenTokens = new Set();
  const seenParams = new Set();
  const seenPairs = new Set();
  for (const [i, t] of tokens.entries()) {
    const malformed = () =>
      fail('invalid_token_list', `tokens[${i}] malformed for verification`);
    if (t === null || typeof t !== 'object' || Array.isArray(t)) malformed();
    if (typeof t.token !== 'string' || !ADDRESS_RE.test(t.token) ||
        t.token.toLowerCase() === ZERO_ADDRESS ||
        typeof t.creator !== 'string' || !ADDRESS_RE.test(t.creator) ||
        t.creator.toLowerCase() === ZERO_ADDRESS ||
        typeof t.launchParamsHash !== 'string' ||
        !BYTES32_RE.test(t.launchParamsHash) ||
        t.launchParamsHash.toLowerCase() === ZERO_BYTES32 ||
        typeof t.name !== 'string' || t.name === '' ||
        exceedsCodePoints(t.name, 256) || utf8(t.name).length > 256 ||
        FORBIDDEN_NAME_RE.test(t.name) || t.name !== t.name.trim() ||
        hasLoneSurrogate(t.name) ||
        typeof t.symbol !== 'string' || t.symbol === '' ||
        exceedsCodePoints(t.symbol, 64) || utf8(t.symbol).length > 64 ||
        FORBIDDEN_NAME_RE.test(t.symbol) || t.symbol !== t.symbol.trim() ||
        hasLoneSurrogate(t.symbol) ||
        typeof t.nonce !== 'string' || t.nonce.length > 78 ||
        !/^(0|[1-9][0-9]*)$/.test(t.nonce) ||
        typeof t.blockNumber !== 'string' || t.blockNumber.length > 20 ||
        !/^[1-9][0-9]*$/.test(t.blockNumber) ||
        typeof t.transactionHash !== 'string' ||
        !BYTES32_RE.test(t.transactionHash) ||
        t.transactionHash.toLowerCase() === ZERO_BYTES32) {
      malformed();
    }
    const pair = `${t.name.toLowerCase()}\u0000${t.symbol.toLowerCase()}`;
    if (seenTokens.has(t.token.toLowerCase()) ||
        seenParams.has(t.launchParamsHash.toLowerCase()) ||
        seenPairs.has(pair)) {
      malformed();
    }
    seenTokens.add(t.token.toLowerCase());
    seenParams.add(t.launchParamsHash.toLowerCase());
    seenPairs.add(pair);
    // Pass 56: an entry launched after the pinned block cannot
    // verify there — the wallet RPC is behind the indexer, which
    // is lag, not an API lie. Say so instead of reporting the
    // token as not launched.
    if (pinnedBlock !== null && BigInt(t.blockNumber) > pinnedBlock) {
      fail('token_list_rpc_lag',
        `token ${t.token.toLowerCase()} launched at block ` +
        `${t.blockNumber}, after the pinned block ${pinnedBlock}; ` +
        'the wallet RPC is behind the index — retry shortly');
    }
  }
  let next = 0;
  let failed = false;
  const verifyOne = async (t) => {
    const bad = (what) => fail('token_list_unverified',
      `token ${t.token.toLowerCase()} failed chain verification (${what}); ` +
      'refusing to render the list');
    // Sequential per token, bounded across tokens: 5 calls each
    // must not become an unbounded wallet-RPC burst. Pass 56:
    // once another worker has failed, stop issuing calls instead
    // of finishing this entry's remaining probes as orphans whose
    // results are discarded.
    const launchedRaw = await call(
      launchpadAddr, encodeIsLaunchedToken(t.token));
    if (failed) return;
    const launched = decodeBool(launchedRaw);
    if (!launched) bad('not launched by this launchpad');
    const registeredRaw = await call(
      launchpadAddr, encodeTokenOf(t.launchParamsHash));
    if (failed) return;
    const registered = decodeAddress(registeredRaw, 'tokenOf');
    if (registered !== t.token.toLowerCase()) {
      bad('launchParamsHash registers a different token');
    }
    const nameRaw = await call(t.token.toLowerCase(), SELECTORS.tokenName);
    if (failed) return;
    const name = decodeAbiString(nameRaw, 'name()', 256);
    if (name !== t.name) bad('name mismatch');
    const symbolRaw = await call(
      t.token.toLowerCase(), SELECTORS.tokenSymbol);
    if (failed) return;
    const symbol = decodeAbiString(symbolRaw, 'symbol()', 64);
    if (symbol !== t.symbol) bad('symbol mismatch');
    const creatorRaw = await call(
      t.token.toLowerCase(), SELECTORS.tokenCreator);
    if (failed) return;
    const creator = decodeAddress(creatorRaw, 'creator()');
    if (creator !== t.creator.toLowerCase()) bad('creator mismatch');
  };
  const worker = async () => {
    while (!failed && next < tokens.length) {
      const t = tokens[next++];
      try {
        await verifyOne(t);
      } catch (e) {
        failed = true;
        throw e;
      }
    }
  };
  await Promise.all(
    Array.from({ length: Math.min(concurrency, tokens.length) }, worker));
  return tokens.length;
}

// --- Config wiring verification ---
//
// web/config.mjs pins the deployment addresses, but nothing
// proved those contracts actually point at each other: a stale
// or mistyped address (one contract from a superseded stack, a
// demo token/curve pair from a different launch) would send
// buys, votes and permit applications at a graph that does not
// exist, and each flow's own checks would only fail deep inside
// — or worse, succeed against the wrong stack. Before any flow
// acts, the page verifies the whole pointer graph on chain at
// one pinned block (the caller's `call(to, data)` must pin it,
// cf. verifyTokenListOnChain) and fails closed on any mismatch:
//
//   launchpad.permitContract() == launchPermit
//   launchpad.factory()        == tokenFactory
//   launchPermit.consumer()    == launchpad
//   launchPermit.authorityPkHash() == config.authorityPkHash
//   launchPermit.verifier()    == verifier
//   tokenFactory.launchpad() / .takeover() /
//     .distributorDeployer() / .launchDeployer() == config
//   revenueTakeover.factory()  == tokenFactory
//   tokenFactory.curveOf(demoToken) == demoCurve
//   demoToken.curve()          == demoCurve
//   demoToken.factory()        == tokenFactory
//   demoCurve.token()/.factory() == demoToken / tokenFactory
//   demoCurve.pancakeFactory()/.wbnb()/.lpRecipient() == pins
//   demoToken.taxRecipient()   == tokenFactory.distributorOf(demoToken)
//   verifier.f1600Helper()     == config.f1600Helper (pass 59)
//
// plus the factory economics CC fixed (below — in code, not
// config, so editing config cannot quietly reprice the stack
// the page trades against), the factory's PancakeSwap/WBNB
// immutables pinned per chain (below), and a platform address
// that is non-zero and not itself a system/chain address
// (platform tax sent to a system contract or precompile would
// trap there). Returns the number of checks performed.

/// Factory economics the page requires, exactly as deployed
/// (deployments/chapel.json economics; CC's parameters: 70/30
/// creator/platform split, 5 BNB virtual reserve, 16 BNB
/// graduation, 85% of supply for sale, LP to the burn address).
export const EXPECTED_FACTORY_ECONOMICS = Object.freeze({
  creatorShareBps: 7000n,
  virtualBnbReserve: 5n * 10n ** 18n,
  graduationThreshold: 16n * 10n ** 18n,
  tokensForSaleBps: 8500n,
  lpRecipient: '0x000000000000000000000000000000000000dead',
});

/// PancakeSwap V2 factory + WBNB the factory must be wired to,
/// per chain (audit fix). These immutables were never
/// value-checked: a paste error at deploy would seed every
/// graduation pool into a fake pair (or wrap BNB into a fake
/// WBNB) forever, and interface probes cannot tell a lookalike
/// from the real contracts. In code, not config, like the
/// economics. Chain 97 values mirror deployments/chapel.json
/// (tools/web_config.test.mjs fails if they drift); chain 56
/// values are the canonical pins copied from
/// script/Deploy.s.sol (BSC_PANCAKE_FACTORY / BSC_WBNB), which
/// the deploy script already enforces on mainnet. Lowercase:
/// decodeAddress returns lowercase. Any other chain id fails
/// closed in verifyConfigWiring — an unpinned chain has no
/// known-good pair to check against.
export const EXPECTED_PANCAKE_WIRING = Object.freeze({
  56: Object.freeze({
    pancakeFactory: '0xca143ce32fe78f1f7019d7d551a6402fc5350c73',
    wbnb: '0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c',
  }),
  97: Object.freeze({
    pancakeFactory: '0x6725f303b657a9451d8ba641348b6761a6cc7a17',
    wbnb: '0xae13d989dac2f0debff460ac112a837c89baa7cd',
  }),
});

export async function verifyConfigWiring(call, config) {
  if (typeof call !== 'function') {
    fail('config_wiring_unverified', 'call must be a function');
  }
  if (config === null || typeof config !== 'object' || Array.isArray(config)) {
    fail('config_wiring_unverified', 'config must be an object');
  }
  const addressFields = [
    'launchpad', 'launchPermit', 'revenueTakeover', 'tokenFactory',
    'verifier', 'f1600Helper', 'distributorDeployer', 'launchDeployer',
    'demoToken', 'demoCurve',
  ];
  const cfg = {};
  for (const field of addressFields) {
    const value = config[field];
    if (typeof value !== 'string' || !ADDRESS_RE.test(value) ||
        value.toLowerCase() === ZERO_ADDRESS ||
        !hasValidAddressChecksum(value)) {
      fail('config_wiring_unverified',
        `config.${field} is not a valid non-zero address`);
    }
    cfg[field] = value.toLowerCase();
  }
  // Two roles at one address means the config mixes stacks (or a
  // copy-paste slipped); no pointer check below could catch a
  // demo token that IS the factory, since curveOf would be read
  // on the wrong contract and could still answer plausibly.
  if (new Set(Object.values(cfg)).size !== addressFields.length) {
    fail('config_wiring_unverified',
      'config addresses are not distinct; refusing to act on a mixed stack');
  }
  if (typeof config.authorityPkHash !== 'string' ||
      !BYTES32_RE.test(config.authorityPkHash) ||
      config.authorityPkHash.toLowerCase() === ZERO_BYTES32) {
    fail('config_wiring_unverified',
      'config.authorityPkHash is not a non-zero bytes32 hash');
  }
  const authorityPkHash = config.authorityPkHash.toLowerCase();
  // The Pancake/WBNB pins are chain-keyed; a chain with no pin
  // (or a non-integer chain id) fails closed before any call,
  // rather than skipping the value check.
  if (typeof config.chainId !== 'number' ||
      !Number.isInteger(config.chainId) ||
      !Object.hasOwn(EXPECTED_PANCAKE_WIRING, config.chainId)) {
    fail('config_wiring_unverified',
      `config.chainId ${short(config.chainId)} has no pinned ` +
      'PancakeSwap/WBNB wiring; refusing to act on this deployment');
  }
  const expectedPancake = EXPECTED_PANCAKE_WIRING[config.chainId];

  let checks = 0;
  const mismatch = (what, got, want) =>
    fail('config_wiring_unverified',
      `config wiring mismatch: ${what} is ${got}, config expects ` +
      `${want}; refusing to act on this deployment`);
  const expectAddress = async (to, getter, want, what) => {
    const got = decodeAddress(
      await call(to, encodeAddressGetter(getter)), what);
    checks++;
    if (got !== want) mismatch(what, got, want);
    return got;
  };

  // Launchpad <-> permit <-> factory triangle, and the permit's
  // verifier + pinned authority key hash.
  await expectAddress(cfg.launchpad, 'permitContract', cfg.launchPermit,
    'launchpad.permitContract()');
  await expectAddress(cfg.launchpad, 'factory', cfg.tokenFactory,
    'launchpad.factory()');
  await expectAddress(cfg.launchPermit, 'consumer', cfg.launchpad,
    'launchPermit.consumer()');
  const onChainPkHash = decodeBytes32(
    await call(cfg.launchPermit, SELECTORS.permitAuthorityPkHash),
    'authorityPkHash()');
  checks++;
  if (onChainPkHash !== authorityPkHash) {
    mismatch('launchPermit.authorityPkHash()', onChainPkHash, authorityPkHash);
  }
  await expectAddress(cfg.launchPermit, 'verifier', cfg.verifier,
    'launchPermit.verifier()');
  // Pass 59: the pinned F1600 helper must be the one the
  // verifier actually calls — the creator-collision and
  // beneficiary system sets trust this pin, and a stale helper
  // address would leave the real helper unblocked.
  await expectAddress(cfg.verifier, 'f1600Helper', cfg.f1600Helper,
    'verifier.f1600Helper()');

  // Factory back-pointers to the rest of the stack.
  await expectAddress(cfg.tokenFactory, 'launchpad', cfg.launchpad,
    'tokenFactory.launchpad()');
  await expectAddress(cfg.tokenFactory, 'takeover', cfg.revenueTakeover,
    'tokenFactory.takeover()');
  await expectAddress(cfg.tokenFactory, 'distributorDeployer',
    cfg.distributorDeployer, 'tokenFactory.distributorDeployer()');
  await expectAddress(cfg.tokenFactory, 'launchDeployer',
    cfg.launchDeployer, 'tokenFactory.launchDeployer()');
  await expectAddress(cfg.revenueTakeover, 'factory', cfg.tokenFactory,
    'revenueTakeover.factory()');

  // Demo token/curve pair: registry and the token itself must
  // agree, or the trade panel prices one curve and approves
  // against another token.
  const registeredCurve = decodeAddress(
    await call(cfg.tokenFactory, encodeCurveOf(cfg.demoToken)), 'curveOf');
  checks++;
  if (registeredCurve !== cfg.demoCurve) {
    mismatch('tokenFactory.curveOf(demoToken)', registeredCurve, cfg.demoCurve);
  }
  await expectAddress(cfg.demoToken, 'curve', cfg.demoCurve,
    'demoToken.curve()');
  await expectAddress(cfg.demoToken, 'factory', cfg.tokenFactory,
    'demoToken.factory()');
  // Pass 59: the demo curve's own pointers. curveOf/token.curve
  // proved the registry and token name this curve, but nothing
  // proved the curve names the demo token back, belongs to this
  // factory, or graduates into the pinned Pancake/WBNB/LP
  // wiring — a curve from a superseded stack could pass the
  // registry check in a mixed config and seed graduation LP
  // into a fake pair or a non-burn recipient.
  await expectAddress(cfg.demoCurve, 'token', cfg.demoToken,
    'demoCurve.token()');
  await expectAddress(cfg.demoCurve, 'factory', cfg.tokenFactory,
    'demoCurve.factory()');
  await expectAddress(cfg.demoCurve, 'pancakeFactory',
    expectedPancake.pancakeFactory, 'demoCurve.pancakeFactory()');
  await expectAddress(cfg.demoCurve, 'wbnb',
    expectedPancake.wbnb, 'demoCurve.wbnb()');
  await expectAddress(cfg.demoCurve, 'lpRecipient',
    EXPECTED_FACTORY_ECONOMICS.lpRecipient, 'demoCurve.lpRecipient()');
  // Pass 59: demo token tax recipient must be the distributor
  // the factory registry names for it — tax sent anywhere else
  // (a system contract, the burn address, an unrelated wallet)
  // never reaches the creator/platform split the page describes.
  const demoDistributor = decodeAddress(
    await call(cfg.tokenFactory, encodeDistributorOf(cfg.demoToken)),
    'distributorOf');
  checks++;
  if (demoDistributor === ZERO_ADDRESS ||
      demoDistributor === EXPECTED_FACTORY_ECONOMICS.lpRecipient ||
      demoDistributor === expectedPancake.pancakeFactory ||
      demoDistributor === expectedPancake.wbnb ||
      verifierKernelAddresses(cfg.verifier).includes(demoDistributor) ||
      Object.values(cfg).includes(demoDistributor) ||
      chainSystemAddressLabel(demoDistributor) !== null) {
    fail('config_wiring_unverified',
      `tokenFactory.distributorOf(demoToken) is ${demoDistributor}, ` +
      'a zero/system/chain address; refusing to act on this deployment');
  }
  await expectAddress(cfg.demoToken, 'taxRecipient', demoDistributor,
    'demoToken.taxRecipient()');

  // Factory economics: exact values, not ranges — a factory
  // deployed with different parameters is a different product
  // than the one the page describes.
  for (const field of [
    'creatorShareBps', 'virtualBnbReserve',
    'graduationThreshold', 'tokensForSaleBps',
  ]) {
    const got = decodeUint256(
      await call(cfg.tokenFactory, encodeFactoryUintGetter(field)));
    checks++;
    if (got !== EXPECTED_FACTORY_ECONOMICS[field]) {
      mismatch(`tokenFactory.${field}()`, got.toString(),
        EXPECTED_FACTORY_ECONOMICS[field].toString());
    }
  }
  await expectAddress(cfg.tokenFactory, 'lpRecipient',
    EXPECTED_FACTORY_ECONOMICS.lpRecipient, 'tokenFactory.lpRecipient()');

  // PancakeSwap factory + WBNB immutables: exact pinned values
  // for this chain (see EXPECTED_PANCAKE_WIRING) — graduation
  // seeds the LP into whatever pair these point at, forever.
  await expectAddress(cfg.tokenFactory, 'pancakeFactory',
    expectedPancake.pancakeFactory, 'tokenFactory.pancakeFactory()');
  await expectAddress(cfg.tokenFactory, 'wbnb',
    expectedPancake.wbnb, 'tokenFactory.wbnb()');

  // Platform: receives 30% of every token's tax. Zero traps it;
  // a system/chain address traps it just as finally (and a
  // platform equal to the LP burn address burns it by design
  // nobody chose). The pinned Pancake/WBNB pair and the
  // verifier's kernel contracts are system addresses too.
  // Pass 59: platform == F1600 helper is covered by the cfg
  // values check now that the helper is a pinned config field;
  // platform == the demo distributor is excluded explicitly.
  const platform = decodeAddress(
    await call(cfg.tokenFactory, encodeAddressGetter('platform')),
    'platform()');
  checks++;
  if (platform === ZERO_ADDRESS ||
      platform === EXPECTED_FACTORY_ECONOMICS.lpRecipient ||
      platform === expectedPancake.pancakeFactory ||
      platform === expectedPancake.wbnb ||
      platform === demoDistributor ||
      verifierKernelAddresses(cfg.verifier).includes(platform) ||
      Object.values(cfg).includes(platform) ||
      chainSystemAddressLabel(platform) !== null) {
    fail('config_wiring_unverified',
      `tokenFactory.platform() is ${platform}, a zero/system/chain ` +
      'address; refusing to act on this deployment');
  }
  return checks;
}
