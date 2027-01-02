// Static page wiring (item 4): EIP-1193 wallet transport over the pure
// frontend_core codec. No dependencies, no build step; serve the repo
// root (e.g. `python3 -m http.server`) and open /web/.
//
// Safety rules carried over from frontend_core:
// - Quotes are eth_call'ed with `from` = connected account (tax is
//   caller-dependent; a quote without from shows the wrong net).
// - The authority pk blob is verified against the hash pinned in
//   config (== LaunchPermit) before it goes into launch calldata.
// - Min-out always comes from a fresh quote minus slippage, never from
//   a stale display value.
import {
  encodeLaunch,
  encodeQuoteBuy,
  encodeQuoteSell,
  encodeBuy,
  encodeSell,
  encodeApprove,
  encodeAllowance,
  encodeBalanceOf,
  decodeQuoteBuy,
  decodeQuoteSell,
  decodeUint256,
  slippageMinOut,
  applySlippageBps,
  parseSlippageBps,
  parseUnits,
  formatUnits,
  buildPermitRequest,
  deriveMetadataHash,
  decodeAuthorityPkResponse,
  encodeTakeoverPropose,
  encodeTakeoverVote,
  encodeTakeoverWithdraw,
  encodeTakeoverExecute,
  encodeTakeoverProposal,
  encodeTakeoverLatest,
  encodeTakeoverStatus,
  encodeTakeoverForVotesNeeded,
  encodeTakeoverLockedOf,
  encodeTakeoverVotedFor,
  decodeTakeoverProposal,
  decodeTakeoverStatus,
  decodeBool,
  validateTakeoverSnapshot,
  assertTakeoverAction,
  assertTakeoverFieldsMatchSnapshot,
  isOptionalProbeRevert,
  collectLatestTokenPages,
  verifyTokenListOnChain,
  TOKEN_LIST_VERIFY_CAP,
  SELECTORS,
  wrapSendError,
  decodePermitIssueResponse,
  PERMIT_MIN_REMAINING_SECONDS,
  validateQuoteBuyAgainstReserves,
  validateQuoteSellAgainstReserves,
  encodeCurveUintGetter,
  assertQuoteWithinDeviation,
  assertQuoteBlockFresh,
  parseHexQuantity,
  parseBlockTag,
  parseWalletChainId,
  validateWalletAccounts,
  validateTxHash,
  validateTxReceipt,
  parseProposalId,
  formatApiError,
  encodeDistributorOf,
  encodeCurveOf,
  encodePairOf,
  encodeAddressGetter,
  decodeAddress,
  classifyTakeoverBeneficiary,
  decodeOptionalAddress,
  chainSystemAddressLabel,
  pendingTxBlock,
  sanitizeLogText,
  pendingTxStorageKey,
  serializePendingTxRecord,
  parseStoredPendingTx,
  deploymentSystemAddresses,
  creatorCollisionLabel,
  verifyConfigWiring,
  permitRecoveryTypedData,
  permitRecoveryDigest,
  apiErrorCode,
} from '../tools/frontend_core.mjs';
import {
  OWNERSHIP_PROOF_DEFAULT_WINDOW_SECONDS,
  attachOwnershipProof,
  permitOwnershipDigest,
  permitOwnershipTypedData,
  recoverOwnershipSigner,
} from '../tools/permit_ownership.mjs';
import { CONFIG } from './config.mjs';

const $ = (id) => document.getElementById(id);
let account = null;
let actionInFlight = false;
// Last quote the user actually saw via the Quote buttons (pass
// 52): { account, curve, input, out, slippageBps } (pass 54:
// slippage bound too — raising slippage after quoting silently
// widened both the deviation gate and the min-out floor past what
// was reviewed). buy()/sell() re-quote
// fresh and refuse the click if the fresh output deviated from
// this beyond tolerance, updating it so the next click is the
// re-confirmation. Quotes fetched inside buy()/sell() do NOT
// overwrite it before the comparison.
let displayedBuyQuote = null;
let displayedSellQuote = null;
// One pending-transaction slot for every send (buy / sell /
// takeover, approves included, and launch since pass 59):
// { label, hash } once the wallet returns a hash,
// { label, sentUnknown: true } when a send error may have
// broadcast anyway. While it is set, every flow refuses at
// entry until the tx mines (receipt success/reverted clears
// it) — a duplicate send against state the simulation cannot
// see would revert at the user's gas cost. sentUnknown blocks
// until reload: only the user, looking at the wallet, can
// prove nothing was sent. connect() must NOT clear this —
// reconnecting is not evidence about the tx. The launch flow
// keeps its permit-cache guard in addition.
// Pass 59 (multi-tab): hash records are also persisted to
// localStorage keyed by {chainId, account} and re-read at
// every assertNoPendingTx entry, so a second tab or a reload
// sees the pending tx too. sentUnknown is never persisted
// (no hash to settle it; reload stays its exit), and the
// permit signature is never persisted.
let pendingTx = null;
let pendingStorageWarned = false;
// Chain id whose config wiring (pointer graph + factory
// economics, frontend_core.verifyConfigWiring) has been
// verified this page load; null until ensureWiringVerified
// succeeds. Keyed by chain id so a config/chain change can
// never inherit a stale verification.
let wiringVerifiedChainId = null;

function log(msg) {
  const el = $('log');
  // Pass 59: sanitize every log line, not only errors — log
  // lines interpolate user-typed token names/symbols and API /
  // RPC strings, and a bidi override there reorders the line
  // exactly like in an error. Internal messages are short; the
  // 2000 cap only bounds hostile interpolations.
  el.textContent += `${sanitizeLogText(msg, 2000)}\n`;
  // Bound the log (pass 35): appends were unbounded and each one
  // re-laid-out the whole text, so a long session (or repeated
  // failing actions) degraded the page quadratically. Keep the
  // most recent tail; the chain/wallet hold the real record.
  if (el.textContent.length > 30_000) {
    // Drop the partial first line too (pass 42): slicing at a
    // fixed offset could leave half a line (or half a surrogate
    // pair) that reads as a complete record.
    const tail = el.textContent.slice(-20_000);
    const nl = tail.indexOf('\n');
    el.textContent = nl >= 0 ? tail.slice(nl + 1) : tail;
  }
}

function fail(msg) {
  // Wallet rejections are not always Error objects; cap + strip
  // control/bidi/invisible chars so a hostile RPC error cannot
  // flood or visually reorder the log (pass 59: the shared
  // sanitizeLogText in frontend_core, also applied by log()).
  log(`Error: ${sanitizeLogText(msg ?? 'unknown error')}`);
}

// Banner/config mismatch guard (pass 54): the static banner says
// Chapel testnet / no real funds. If config is ever swapped to
// BSC mainnet (56) without updating the page, users would sign
// real-funds transactions under a testnet banner — refuse to
// start instead. Any other non-Chapel chain re-renders the banner
// from CONFIG so the page never claims a network it is not on.
// Runs before button wiring below, so a refusal leaves every
// action inert.
{
  const banner = $('networkBanner');
  if (CONFIG.chainId === 56) {
    banner.textContent =
      'ERROR: config points at BSC mainnet (chain 56) but this page ' +
      'is the Chapel testnet demo; refusing to start.';
    log('refusing to start: CONFIG.chainId is 56 (BSC mainnet) ' +
      'under a Chapel testnet banner');
    throw new Error('mainnet config under testnet banner; refusing to start');
  }
  banner.textContent = CONFIG.chainId === 97
    ? `Real ML-DSA-65 post-quantum launch permits on BSC. ` +
      `${CONFIG.chainName} demo — test tokens only, no real funds.`
    : `Real ML-DSA-65 post-quantum launch permits on BSC. ` +
      `Configured for ${CONFIG.chainName} (chain ${CONFIG.chainId}) — ` +
      'verify the network in your wallet before signing.';
}

async function rpc(method, params) {
  if (!window.ethereum) throw new Error('no EIP-1193 wallet found');
  return window.ethereum.request({ method, params });
}

// Read-only RPC with a timeout (pass 42): a hung wallet/RPC left
// every button disabled forever (the action lock only releases
// when the action settles). Reads are safe to abandon — nothing
// was sent. Sends, account requests, and chain switches are NOT
// timed out: they wait on the user in the wallet, and abandoning
// a send would recreate the sent-but-untracked ambiguity the
// launch cache exists to avoid.
const RPC_READ_TIMEOUT_MS = 30_000;
async function rpcRead(method, params) {
  let timer;
  try {
    return await Promise.race([
      rpc(method, params),
      new Promise((_, reject) => {
        timer = setTimeout(
          () => reject(new Error(`wallet RPC ${method} timed out after 30s`)),
          RPC_READ_TIMEOUT_MS,
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function call(to, data, blockTag = 'latest') {
  // from is mandatory: quotes are caller-dependent (see header).
  return rpcRead('eth_call', [{ from: account, to, data }, blockTag]);
}

// Quote + reserves at one block (pass 52): the reserve cross-
// check in frontend_core recomputes the quote exactly, which is
// only sound if every read sees the same curve state — 'latest'
// reads straddling another trade would false-reject. The block
// is the current head, so the snapshot is at most seconds old;
// the deviation gate + slippage bound movement after it.
async function pinnedHead() {
  const blockTag = parseBlockTag(await rpcRead('eth_blockNumber', []));
  // Head freshness (pass 53): a lagging RPC's old head is
  // self-consistent, so only its timestamp exposes the staleness.
  // Pass 54: the fetched block's number must equal the pinned tag
  // (assertQuoteBlockFresh), so freshness is proven for the exact
  // block every pinned read below will see.
  const blockMs = assertQuoteBlockFresh(
    await rpcRead('eth_getBlockByNumber', [blockTag, false]),
    Date.now(), blockTag);
  return { blockTag, blockTimestamp: BigInt(Math.floor(blockMs / 1000)) };
}

async function curveSnapshot(quoteData) {
  const { blockTag } = await pinnedHead();
  const [quoteHex, reserveBnb, reserveToken, realBnb, graduationThreshold] =
    await Promise.all([
      call(CONFIG.demoCurve, quoteData, blockTag),
      call(CONFIG.demoCurve, encodeCurveUintGetter('reserveBnb'), blockTag),
      call(CONFIG.demoCurve, encodeCurveUintGetter('reserveToken'), blockTag),
      call(CONFIG.demoCurve, encodeCurveUintGetter('realBnb'), blockTag),
      call(CONFIG.demoCurve, encodeCurveUintGetter('graduationThreshold'), blockTag),
    ]);
  return {
    quoteHex,
    reserves: {
      reserveBnb: decodeUint256(reserveBnb),
      reserveToken: decodeUint256(reserveToken),
      realBnb: decodeUint256(realBnb),
      graduationThreshold: decodeUint256(graduationThreshold),
    },
  };
}

// Deviation gate shared by buy/sell (pass 52). `displayed` is the
// quote snapshot from the Quote button (or null); on a breach the
// caller stores `fresh` as the new displayed quote and this
// throws, so the next click re-confirms against what is now on
// screen. Pass 53: no comparable displayed quote (Buy clicked
// without Quote, or the input changed after quoting) is also a
// refusal — the fresh quote becomes the displayed one and the
// user confirms it with a second click, instead of signing a
// min-out derived from a quote they never reviewed. Returns the
// reviewed output so the caller can floor min-out against it:
// deviation tolerance and slippage used to compound (fresh 1%
// below displayed passed the gate, execution could land another
// slippage step below fresh), so min-out is now the higher of
// the fresh and displayed slippage floors.
function assertDisplayedQuoteFresh(displayed, fresh, side, storeDisplayed) {
  // Pass 54: slippage is part of the reviewed quote. Changing it
  // after quoting re-confirms like changing the input — otherwise
  // the deviation threshold and min-out floor both widen past the
  // terms on screen at quote time.
  if (!displayed || displayed.account !== account ||
      displayed.curve !== CONFIG.demoCurve || displayed.input !== fresh.input ||
      displayed.slippageBps !== fresh.slippageBps) {
    storeDisplayed(fresh);
    throw new Error(
      `review the displayed quote, then click ${side} again to confirm`);
  }
  try {
    assertQuoteWithinDeviation({
      displayedOut: displayed.out,
      freshOut: fresh.out,
      slippageBps: fresh.slippageBps,
    });
  } catch (e) {
    if (e?.code === 'quote_deviation') {
      storeDisplayed(fresh);
      throw new Error(
        `${side} ${e.message}; displayed quote updated — review it and click ${side} again to confirm`);
    }
    throw e;
  }
  return displayed.out;
}

// Re-check chain + selected account immediately before every send.
// connect() checked once, but the user can switch network/account in
// the wallet afterwards; without this, buy() would send real BNB to
// the Chapel curve address on whatever chain is now selected.
async function assertWallet() {
  requireAccount();
  const chainId = parseWalletChainId(await rpcRead('eth_chainId', []));
  if (chainId !== CONFIG.chainId) {
    throw new Error(
      `wallet is on chain ${chainId}, need ${CONFIG.chainId} (${CONFIG.chainName}); ` +
        'switch network and retry',
    );
  }
  const accounts = validateWalletAccounts(await rpcRead('eth_accounts', []));
  if (!accounts[0] || accounts[0].toLowerCase() !== account.toLowerCase()) {
    throw new Error('wallet account changed; reconnect and retry');
  }
}

async function send(to, data, valueWei = 0n) {
  await assertWallet();
  // Pass 54: bind the tx to the configured chain in the request
  // itself, not only via assertWallet's pre-check — a wallet that
  // switches network between the check and the popup must refuse
  // or flag the mismatch instead of sending on the wrong chain.
  const tx = {
    from: account, to, data,
    chainId: '0x' + CONFIG.chainId.toString(16),
  };
  if (valueWei > 0n) tx.value = '0x' + valueWei.toString(16);
  // A wallet rejection means nothing was sent; a malformed hash
  // after a resolved send means a tx may exist that this page
  // cannot track. Tag the latter (pass 24) so callers with retry
  // state (the launch permit cache) can refuse blind reuse.
  // Pass 56: the same applies to send ERRORS — only EIP-1193
  // 4001 (user rejected) proves nothing was broadcast; internal
  // or transport errors can surface after broadcast, and treating
  // them as "not sent" let a launch retry double-send against a
  // pending tx the simulate could not see. Audit fix: tagging
  // goes through wrapSendError, which returns a fresh tagged
  // Error for every non-4001 failure — assigning onto the
  // wallet's object skipped string/number rejections and threw
  // a masking TypeError on frozen error objects.
  let rawHash;
  try {
    rawHash = await rpc('eth_sendTransaction', [tx]);
  } catch (e) {
    throw wrapSendError(e);
  }
  let hash;
  try {
    hash = validateTxHash(rawHash);
  } catch (e) {
    throw wrapSendError(e);
  }
  log(`tx sent: ${hash}`);
  return hash;
}

// Shared pending-tx storage (pass 59, see pendingTx above).
// Storage unavailable (private mode, blocked cookies, quota)
// degrades to the in-memory slot with a one-time warning —
// never to "nothing pending" for a record this tab holds, and
// never a hard failure that strands the page. A malformed
// stored record is different: parseStoredPendingTx throws and
// the caller blocks (fail closed).
function warnPendingStorageUnavailable() {
  if (pendingStorageWarned) return;
  pendingStorageWarned = true;
  log('warning: localStorage unavailable; the pending-transaction ' +
    'guard covers this tab only — do not send from another tab ' +
    'while a transaction is pending');
}

function readStoredPendingTx() {
  if (!account) return null;
  let raw;
  try {
    raw = window.localStorage.getItem(
      pendingTxStorageKey(CONFIG.chainId, account));
  } catch {
    warnPendingStorageUnavailable();
    return null;
  }
  return parseStoredPendingTx(raw, { chainId: CONFIG.chainId, account });
}

function writeStoredPendingTx(record) {
  if (!account) return;
  // Serialize outside the storage try: a malformed record is a
  // page bug and must surface, not degrade silently. Only hash
  // records reach here (sentUnknown is never persisted).
  const text = serializePendingTxRecord({
    chainId: CONFIG.chainId, account,
    label: record.label, hash: record.hash,
  });
  try {
    window.localStorage.setItem(
      pendingTxStorageKey(CONFIG.chainId, account), text);
  } catch {
    warnPendingStorageUnavailable();
  }
}

function clearStoredPendingTx(hash) {
  if (!account) return;
  try {
    const key = pendingTxStorageKey(CONFIG.chainId, account);
    const raw = window.localStorage.getItem(key);
    if (raw === null) return;
    let stored;
    try {
      stored = parseStoredPendingTx(
        raw, { chainId: CONFIG.chainId, account });
    } catch {
      // Malformed stored record: leave it in place so the next
      // entry blocks on it instead of silently discarding the
      // only evidence of a possible pending tx.
      return;
    }
    // Only clear the record that just mined; a different stored
    // hash (another tab's newer send) must keep blocking.
    if (stored?.hash === hash) window.localStorage.removeItem(key);
  } catch {
    warnPendingStorageUnavailable();
  }
}

// Entry guard for every send flow (see pendingTx above). Runs
// FIRST in buy/sell/takeover flows — before quote-arming, loads,
// or approve branches — so a blocked click changes no displayed
// state and leaves no allowance behind; launch runs it right
// after assertWallet (it needs the account for the storage key)
// and again immediately before sending. The shared stored
// record is re-read on every entry (pass 59): another tab's
// pending tx blocks this tab, and a malformed stored record
// blocks even when this tab holds nothing. A mined receipt
// (success or reverted: either way the outcome is known)
// clears both slots; a pending receipt, a malformed receipt
// (validateTxReceipt throws, slot kept), a receipt-read
// failure, and sentUnknown all keep blocking.
async function assertNoPendingTx() {
  const stored = readStoredPendingTx();
  if (pendingTx && !pendingTx.hash) {
    // sentUnknown / malformed in-memory record: no receipt can
    // settle it, and it outranks any stored hash record.
    throw new Error(pendingTxBlock(pendingTx).message);
  }
  // In-memory first: if persisting a newer send failed, storage
  // may still hold an older record, and checking the older one
  // first would clear it and wave the newer pending tx through.
  // The stored record is checked on the next entry (guardedSend
  // re-asserts immediately before sending).
  const record = pendingTx?.hash ? pendingTx : stored;
  if (!record) return;
  // A receipt read on the wrong chain proves nothing about this
  // tx (same-hash receipts exist on forks/replays); refuse to
  // clear — or to proceed — until the wallet is back on the
  // configured chain. No account check: the receipt is public,
  // and a switched account must not strand the slot forever.
  const chainId = parseWalletChainId(await rpcRead('eth_chainId', []));
  if (chainId !== CONFIG.chainId) {
    throw new Error(
      `previous ${record.label} tx ${record.hash} is ` +
        `unresolved and the wallet is on chain ${chainId}, need ` +
        `${CONFIG.chainId} (${CONFIG.chainName}); switch network ` +
        'before sending another transaction');
  }
  let receiptState;
  try {
    receiptState = validateTxReceipt(
      await rpcRead('eth_getTransactionReceipt', [record.hash]),
      record.hash,
    );
  } catch (e) {
    // Pass 59: name the tx whose receipt could not be read —
    // a bare RPC error left the user unable to tell which
    // pending transaction is blocking every flow.
    throw new Error(
      `previous ${record.label} tx ${record.hash}: could not ` +
        `read its receipt (${e?.message ?? e}); refusing to send ` +
        'another transaction until its outcome is known');
  }
  const block = pendingTxBlock(record, receiptState);
  if (block) throw new Error(block.message);
  log(`previous ${record.label} tx ${record.hash} ${receiptState}`);
  if (pendingTx?.hash === record.hash) pendingTx = null;
  clearStoredPendingTx(record.hash);
}

// The only send path for non-launch flows: record the outcome
// in the pending slot (and, for a hash, in shared storage)
// before returning/throwing, so the next flow entry — in any
// tab — can gate on it. A user rejection (no txMayHaveBeenSent
// tag) records nothing — nothing was sent. sentUnknown stays
// in-memory only (pass 59): it has no hash to settle against,
// so persisting it would strand future sessions.
async function guardedSend(label, to, data, valueWei = 0n) {
  await assertNoPendingTx();
  let hash;
  try {
    hash = await send(to, data, valueWei);
  } catch (e) {
    if (e?.txMayHaveBeenSent) {
      pendingTx = { label, sentUnknown: true };
    }
    throw e;
  }
  pendingTx = { label, hash };
  writeStoredPendingTx(pendingTx);
  return hash;
}

// Verify the pinned deployment actually points at itself
// (frontend_core.verifyConfigWiring: launchpad/permit/factory/
// takeover pointer graph, authority pk hash, demo token/curve
// pair, factory economics, Pancake/WBNB pins, platform sanity)
// before any flow acts on it. Memoized per chain id for the
// page load — the graph is immutable wiring, re-reading it per
// click would only add RPC load — but the wallet is
// re-asserted after every call, memoized or not, since
// verification reads can take seconds during which the user
// may switch chain/account. Fails closed: a mismatch or RPC
// failure leaves the memo unset and the calling flow does not
// proceed. Audit fix: the memo is assigned only AFTER the
// final assertWallet succeeds, with no await in between —
// assigning it right after the reads let a mid-verification
// chain switch poison the memo with wrong-chain reads, and
// the real stack was then never verified.
async function ensureWiringVerified() {
  await assertWallet();
  let verified = null;
  if (wiringVerifiedChainId !== CONFIG.chainId) {
    const { blockTag } = await pinnedHead();
    const checks = await verifyConfigWiring(
      (to, data) => call(to, data, blockTag), CONFIG);
    verified = { blockTag, checks };
  }
  await assertWallet();
  if (verified !== null) {
    wiringVerifiedChainId = CONFIG.chainId;
    log(`config wiring verified on chain ${CONFIG.chainId} ` +
      `at block ${BigInt(verified.blockTag)} (${verified.checks} checks)`);
  }
}

// Preflight a state-changing call with eth_call before asking the
// wallet to send it: an honest RPC revert here (cooldown, unknown
// token, voting closed) costs nothing, the same revert on chain
// costs gas. Simulation success guarantees nothing — state can move
// before the tx mines — it only filters guaranteed failures.
async function simulate(to, data, valueWei = 0n) {
  // Pass 56: re-assert chain/account here too. Flows reach
  // simulate after long awaits (pk fetch + signature + POST,
  // beneficiary probes, takeover load); a chain switch in that
  // window made simulate report a misleading "would revert"
  // from the wrong chain (send() already re-asserts, so nothing
  // could be sent wrong-chain — but the diagnosis lied).
  await assertWallet();
  try {
    const tx = { from: account, to, data };
    if (valueWei > 0n) tx.value = '0x' + valueWei.toString(16);
    await rpcRead('eth_call', [tx, 'latest']);
  } catch (e) {
    // Cap the echoed RPC message (pass 42): fail() caps display,
    // but the unbounded string was built and retained first.
    throw new Error(
      `transaction would revert: ${String(e?.message ?? e).slice(0, 500)}`);
  }
}

function requireAccount() {
  if (!account) throw new Error('connect wallet first');
}

// Permit API errors are JSON ({error: {code, message}}); a proxy failure
// may return HTML instead. Parse defensively so the user sees the
// HTTP status, not an opaque JSON SyntaxError.
const FETCH_TIMEOUT_MS = 15_000;
// Largest legitimate body is one token-list page (200 entries, pass 55);
// authority-pk is ~76 KB of hex. Cap well above both so a hostile /
// misconfigured API cannot freeze the tab with an unbounded body
// (the decoders' caps only run after a full parse), and time out so
// a hanging endpoint does not leave the button disabled forever.
const FETCH_MAX_BYTES = 4 * 1024 * 1024;

async function fetchJson(url, options) {
  const res = await fetch(url, {
    ...options,
    // Pass 52: token list / authority-pk must never come from an
    // HTTP cache (stale list after rotation, stale pk hash-pin
    // failure); the API is the only source.
    cache: 'no-store',
    // The API base is pinned in config; a redirect (hosting
    // misconfiguration, downgrade to http) must fail, not be
    // followed with the permit request body (pass 16).
    redirect: 'error',
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  // Transport failure vs unparseable body are different events
  // (pass 24): a timeout/reset mid-body used to be swallowed into
  // json=null exactly like a proxy's HTML error page, so a POST
  // /permits whose 201 body was cut in transit surfaced as a
  // generic decode error — while the permit had in fact been
  // issued and its slot burned. Body-read failures now throw;
  // json=null means only "body arrived whole but is not JSON",
  // which callers report via the HTTP status.
  let buf;
  try {
    const reader = res.body?.getReader();
    if (!reader) throw new Error('no response body');
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      // Pass 42: a non-Uint8Array chunk made total NaN, silently
      // disabling the size cap before buf.set threw.
      if (!(value instanceof Uint8Array)) {
        throw new Error('response body chunk is not bytes');
      }
      total += value.length;
      if (total > FETCH_MAX_BYTES) {
        await reader.cancel();
        throw new Error(`response too large (> ${FETCH_MAX_BYTES} bytes)`);
      }
      chunks.push(value);
    }
    buf = new Uint8Array(total);
    let at = 0;
    for (const c of chunks) { buf.set(c, at); at += c.length; }
  } catch (e) {
    if (e.message?.startsWith('response too large')) throw e;
    throw new Error(
      `HTTP ${res.status} response body unreadable: ${e?.message ?? e}`);
  }
  let json = null;
  try {
    json = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buf));
  } catch {
    json = null;
  }
  return { res, json };
}

function slippageBps() {
  return parseSlippageBps($('slippage').value);
}

async function connect() {
  const accounts = validateWalletAccounts(
    await rpc('eth_requestAccounts', []),
  );
  const chainId = parseWalletChainId(await rpcRead('eth_chainId', []));
  if (chainId !== CONFIG.chainId) {
    await rpc('wallet_switchEthereumChain', [
      { chainId: '0x' + CONFIG.chainId.toString(16) },
    ]);
    // A resolved switch request is not proof: re-read chain + account
    // before recording a session (pass 14).
    const after = parseWalletChainId(await rpcRead('eth_chainId', []));
    if (after !== CONFIG.chainId) {
      throw new Error(
        `wallet stayed on chain ${after}, need ${CONFIG.chainId} (${CONFIG.chainName})`,
      );
    }
    const current = validateWalletAccounts(await rpcRead('eth_accounts', []));
    if (current[0].toLowerCase() !== accounts[0].toLowerCase()) {
      throw new Error('wallet account changed during network switch; reconnect');
    }
  }
  // Record the account only once the wallet is on the right chain;
  // a rejected switch must not leave a usable-looking session.
  account = accounts[0];
  // Quotes are caller-dependent; a previous account's displayed
  // quote must not gate (or bless) this account's trades.
  displayedBuyQuote = null;
  displayedSellQuote = null;
  $('account').textContent = account;
  log(`connected ${account} on chain ${CONFIG.chainId} (${CONFIG.chainName})`);
}

async function quoteBuy(recordDisplayed = true) {
  // Assert before reading, not just before sending (pass 16): a
  // quote read on the wrong chain must never become a min-out.
  await assertWallet();
  await ensureWiringVerified();
  const bnbIn = parseUnits($('buyBnb').value);
  const { quoteHex, reserves } = await curveSnapshot(encodeQuoteBuy(bnbIn));
  const q = validateQuoteBuyAgainstReserves(
    decodeQuoteBuy(quoteHex), bnbIn, reserves);
  // Pass 54: the displayed quote states its input, slippage and
  // min-out floor, and the snapshot binds all three — the terms
  // reviewed are the terms the deviation gate enforces.
  const bps = slippageBps();
  $('buyQuote').textContent =
    `${formatUnits(bnbIn)} BNB in: net out ${formatUnits(q.netOut)} PQT, ` +
    `min-out ${formatUnits(applySlippageBps(q.netOut, bps))} PQT ` +
    `at ${(bps / 100).toFixed(2)}% slippage` +
    (q.refund > 0n ? `, refund ${formatUnits(q.refund)} BNB (graduation)` : '');
  const snapshot = {
    account, curve: CONFIG.demoCurve, input: bnbIn, out: q.netOut,
    slippageBps: bps,
  };
  if (recordDisplayed) displayedBuyQuote = snapshot;
  return { bnbIn, q, snapshot };
}

async function buy() {
  await assertNoPendingTx();
  await ensureWiringVerified();
  // Fresh quote, never stale UI — but if the user reviewed a
  // displayed quote for this input and the fresh one moved
  // beyond tolerance, refuse this click (pass 52).
  const { bnbIn, q, snapshot } = await quoteBuy(false);
  const reviewedOut = assertDisplayedQuoteFresh(displayedBuyQuote, snapshot, 'Buy',
    (fresh) => { displayedBuyQuote = fresh; });
  const minNetOut = [
    slippageMinOut(q.netOut, snapshot.slippageBps),
    slippageMinOut(reviewedOut, snapshot.slippageBps),
  ].reduce((a, b) => (a > b ? a : b));
  // Show the slippage floor before simulate/wallet (pass 51): the
  // wallet popup shows value + calldata, not the decoded min-out,
  // so without this line the user confirms a floor they never saw.
  // Pass 54: echo the BNB input and any graduation refund too —
  // the wallet shows value, but not that part of it comes back.
  log(`buy ${formatUnits(bnbIn)} BNB in, net out ${formatUnits(q.netOut)} PQT` +
    (q.refund > 0n ? `, refund ${formatUnits(q.refund)} BNB (graduation)` : '') +
    `, min-out (slippage floor): ${formatUnits(minNetOut)} PQT`);
  const data = encodeBuy(minNetOut);
  await simulate(CONFIG.demoCurve, data, bnbIn);
  await guardedSend('buy', CONFIG.demoCurve, data, bnbIn);
  // Own trade moved the price; the reviewed quote is spent.
  displayedBuyQuote = null;
}

async function quoteSell(recordDisplayed = true) {
  await assertWallet();
  await ensureWiringVerified();
  const grossIn = parseUnits($('sellAmt').value);
  const { quoteHex, reserves } = await curveSnapshot(encodeQuoteSell(grossIn));
  const q = validateQuoteSellAgainstReserves(
    decodeQuoteSell(quoteHex), grossIn, reserves);
  // Pass 54: input + slippage + min-out in the displayed quote,
  // slippage bound into the snapshot (cf. quoteBuy).
  const bps = slippageBps();
  $('sellQuote').textContent =
    `${formatUnits(grossIn)} PQT in: BNB out ${formatUnits(q.bnbOut)}, ` +
    `min-out ${formatUnits(applySlippageBps(q.bnbOut, bps))} BNB ` +
    `at ${(bps / 100).toFixed(2)}% slippage`;
  const snapshot = {
    account, curve: CONFIG.demoCurve, input: grossIn, out: q.bnbOut,
    slippageBps: bps,
  };
  if (recordDisplayed) displayedSellQuote = snapshot;
  return { grossIn, q, snapshot };
}

async function sell() {
  await assertNoPendingTx();
  await ensureWiringVerified();
  const { grossIn, q, snapshot } = await quoteSell(false);
  // Deviation gate BEFORE balance/approve (pass 52): approving
  // for a sale whose quote already moved leaves a live allowance
  // behind for a trade the user then declines to re-confirm.
  const reviewedOut = assertDisplayedQuoteFresh(displayedSellQuote, snapshot, 'Sell',
    (fresh) => { displayedSellQuote = fresh; });
  // Balance before approve (pass 16, same class as pass 15's vote
  // gate): approving for tokens the seller does not hold leaves a
  // live allowance behind for a sale that then reverts.
  const balance = decodeUint256(
    await call(CONFIG.demoToken, encodeBalanceOf(account)),
  );
  if (balance < grossIn) {
    throw new Error(
      `sell amount ${formatUnits(grossIn)} exceeds your token balance ${formatUnits(balance)}`,
    );
  }
  const allowance = decodeUint256(
    await call(CONFIG.demoToken, encodeAllowance(account, CONFIG.demoCurve)),
  );
  if (allowance < grossIn) {
    // Simulate the approve too (pass 35): it was the one send with
    // no preflight, so a reverting approve (paused token) cost gas
    // the main-flow simulation exists to save.
    const approveData = encodeApprove(CONFIG.demoCurve, grossIn);
    // Pass 54: pre-sign summary — the wallet popup does not decode
    // approve(spender, amount), so name all three before signing.
    log(`approve spender ${CONFIG.demoCurve} to spend ` +
      `${formatUnits(grossIn)} of token ${CONFIG.demoToken}`);
    await simulate(CONFIG.demoToken, approveData);
    await guardedSend('sell approve', CONFIG.demoToken, approveData);
    // Pass 54: allowance persistence warning — it stays live until
    // spent or revoked, including if the sell never happens.
    log('approve sent; the allowance stays live until spent or ' +
      'revoked — wait for it to mine, then sell again');
    return;
  }
  const minBnbOut = [
    slippageMinOut(q.bnbOut, snapshot.slippageBps),
    slippageMinOut(reviewedOut, snapshot.slippageBps),
  ].reduce((a, b) => (a > b ? a : b));
  // Show the slippage floor before simulate/wallet (pass 51, cf. buy).
  log(`sell ${formatUnits(grossIn)} PQT, min-out (slippage floor): ${formatUnits(minBnbOut)} BNB`);
  const data = encodeSell(grossIn, minBnbOut);
  await simulate(CONFIG.demoCurve, data);
  await guardedSend('sell', CONFIG.demoCurve, data);
  displayedSellQuote = null;
}

// Issued permit cache: a permit is rate-limited (1 live per address,
// 3/day), so a retry after a wallet rejection or a failed send must
// reuse the same permit instead of applying for a new one (which the
// API would refuse while this one is live). Keyed by the exact
// request body; dropped once expired. Once a launch tx is sent the
// entry records its hash (pass 24): reuse is then gated on the
// receipt, because a second click while the tx is pending would
// otherwise send a duplicate launch with the same permit (the
// eth_call simulation reads `latest`, which excludes the pending
// tx, so it cannot catch this). sentUnknown marks a send whose
// outcome this page could not track (malformed tx hash).
let issuedPermitCache = null; // { key, issued, sentHash?, sentUnknown? }

async function launch() {
  // Assert chain + account BEFORE applying for the rate-limited
  // permit (pass 16): send()'s check came after issuance, so a
  // wallet switched since connect burned the 1-live slot on a
  // permit bound to an account/chain the user was no longer on.
  await assertWallet();
  // Pass 59: launch joins the shared pending-tx guard. A pending
  // tx from any flow/tab (including a previous launch whose hash
  // is in shared storage) blocks before a permit slot is touched;
  // a mined previous launch clears here and the permit-cache
  // receipt gate below then reports success/reverted precisely.
  await assertNoPendingTx();
  if (!CONFIG.permitApiBase) {
    throw new Error('permit API not hosted yet (config.permitApiBase empty)');
  }
  // Wiring verified before the form is read or any permit slot
  // is touched: applying against a miswired stack burns the
  // 1-live slot on a permit this page could never launch.
  await ensureWiringVerified();
  // Creator-collision guard (pass 59): creator == a system
  // contract / verifier kernel / F1600 helper / chain system
  // address / burn address traps or leaks the creator tax share
  // from the first trade. Refuse here — after wiring is proven,
  // before any permit application burns the rate-limit slot.
  // creator == platform is NOT refused (policy pending); it only
  // warns below when the platform read succeeds.
  const collision = creatorCollisionLabel(account, CONFIG);
  if (collision) {
    throw new Error(
      `creator ${account} is ${collision}; refusing to launch ` +
        'with a system address as creator');
  }
  try {
    const platform = decodeAddress(
      await call(CONFIG.tokenFactory, encodeAddressGetter('platform')),
      'platform');
    if (platform === account.toLowerCase()) {
      log('warning: creator is the platform address; the creator ' +
        'and platform tax shares will both go to this address');
    }
  } catch {
    // Warning only: a failed platform read must not block a
    // launch the wiring verification already approved.
  }
  const name = $('launchName').value.trim();
  const symbol = $('launchSymbol').value.trim();
  const totalSupply = parseUnits($('launchSupply').value);
  const body = buildPermitRequest({
    launcher: account,
    name,
    symbol,
    totalSupply,
    // Signer rejects zero metadataHash; commit to the launch
    // description until hosted metadata exists (pass 12).
    metadataHash: deriveMetadataHash({ launcher: account, name, symbol, totalSupply }),
  });
  const cacheKey = JSON.stringify(body);
  // Receipt gate before any reuse (pass 24, see cache comment):
  // pending -> wait; success -> this permit already launched;
  // reverted -> the whole launch tx reverted atomically, so the
  // permit nonce was never consumed and reuse is safe.
  if (issuedPermitCache?.key === cacheKey && issuedPermitCache.sentUnknown) {
    throw new Error(
      'a previous launch send could not be tracked; check the wallet ' +
        'for a launch transaction before retrying (reload the page ' +
        'once you have confirmed none was sent)');
  }
  if (issuedPermitCache?.key === cacheKey && issuedPermitCache.sentHash) {
    const sentHash = issuedPermitCache.sentHash;
    let receiptState;
    try {
      receiptState = validateTxReceipt(
        await rpcRead('eth_getTransactionReceipt', [sentHash]),
        sentHash,
      );
    } catch (e) {
      // Pass 59: label+hash context, cf. assertNoPendingTx.
      throw new Error(
        `previous launch tx ${sentHash}: could not read its ` +
          `receipt (${e?.message ?? e}); refusing to launch ` +
          'again until its outcome is known');
    }
    if (receiptState === 'pending') {
      throw new Error(
        `launch tx ${sentHash} is still pending; wait for it to mine ` +
          'before launching again');
    }
    if (receiptState === 'success') {
      issuedPermitCache = null;
      throw new Error(
        `this token already launched in tx ${sentHash}; ` +
          'load the token list to see it');
    }
    log(`previous launch tx ${sentHash} reverted; reusing its permit`);
    delete issuedPermitCache.sentHash;
  }
  const nowSeconds = Math.floor(Date.now() / 1000);
  // A cached permit inside the safety margin (pass 20) must not be
  // raced against expiry, and applying for a fresh one would only
  // 409 while it is live — say so plainly instead.
  if (
    issuedPermitCache?.key === cacheKey &&
    issuedPermitCache.issued.permit.expiry > BigInt(nowSeconds) &&
    issuedPermitCache.issued.permit.expiry <=
      BigInt(nowSeconds + PERMIT_MIN_REMAINING_SECONDS)
  ) {
    throw new Error(
      'cached permit expires within 10 minutes; wait for it to expire, then launch again',
    );
  }
  let issued =
    issuedPermitCache?.key === cacheKey &&
    issuedPermitCache.issued.permit.expiry >
      BigInt(nowSeconds + PERMIT_MIN_REMAINING_SECONDS)
      ? issuedPermitCache.issued
      : null;
  // Fetch + verify the authority pk BEFORE applying for a permit:
  // if the pk endpoint is down, no rate-limited permit slot is burned.
  const pkFetch = await fetchJson(`${CONFIG.permitApiBase}/authority-pk`);
  if (!pkFetch.res.ok) {
    throw new Error(
      `authority-pk fetch failed: ${formatApiError(pkFetch.json) ?? `HTTP ${pkFetch.res.status}`}`);
  }
  // Verified against the pinned hash, never the response's own claim.
  const authorityPk = decodeAuthorityPkResponse(
    pkFetch.json,
    CONFIG.authorityPkHash,
  );
  if (issued) {
    log(`reusing previously issued permit (log seq ${issued.logSeq})`);
  } else {
    // Ownership proof: the API only issues to the launcher wallet
    // itself (slot-burning gate). Sign AFTER the authority-pk
    // fetch above, so a down pk endpoint does not cost a wallet
    // popup, and re-assert chain/account first — the pk fetch can
    // take up to FETCH_TIMEOUT_MS, during which the user may have
    // switched account. The typed data binds every launch param
    // plus a 10-minute deadline; it authorizes nothing on chain
    // and costs no gas.
    //
    // Three failures below mean a permit may already be live for
    // this launcher with its signature lost to this page —
    // transport failure mid-POST, an undecodable 201, and 409
    // live_permit_exists (an earlier attempt, possibly in another
    // session, already issued). Those tag their error
    // permitRecoveryTrigger and fall through to ONE recovery
    // attempt (POST /permits/recover with a fresh PermitRecovery
    // proof for the identical params) instead of surfacing
    // immediately; every other failure (signature refused, wrong
    // account, other API refusals) throws as before, since no
    // permit was requested or the API refused on the merits.
    let originalPermitError = null;
    try {
      await assertWallet();
      // Summary before the signature popup (pass 53): the wallet
      // shows totalSupply in base units, so the typed whole-token
      // supply is unverifiable there; log what is being signed in
      // human units first.
      log(`sign permit request: "${name}" (${symbol}), supply ` +
        `${formatUnits(totalSupply)}, launcher ${account} (no gas, ` +
        'authorizes nothing on chain)');
      const ownershipDeadline =
        Math.floor(Date.now() / 1000) + OWNERSHIP_PROOF_DEFAULT_WINDOW_SECONDS;
      const proofArgs = {
        chainId: CONFIG.chainId,
        permitAddress: CONFIG.launchPermit,
        params: body,
        deadline: ownershipDeadline,
      };
      let ownershipSignature;
      try {
        ownershipSignature = await rpc('eth_signTypedData_v4', [
          account,
          JSON.stringify(permitOwnershipTypedData(proofArgs)),
        ]);
      } catch (e) {
        throw new Error(
          `wallet signature for the permit request was not completed: ` +
            `${String(e?.message ?? e).slice(0, 300)}. No permit was requested`,
        );
      }
      // Verify locally before POSTing: a signature from a different
      // account than the launcher (account switched inside the
      // wallet popup) would only earn a server 401; say so here
      // instead. attachOwnershipProof shape-checks the signature.
      const signedBody = attachOwnershipProof(body, {
        deadline: ownershipDeadline,
        signature: ownershipSignature,
      });
      if (
        recoverOwnershipSigner(
          permitOwnershipDigest(proofArgs),
          signedBody.ownershipSignature,
        ) !== account.toLowerCase()
      ) {
        throw new Error(
          'wallet signed the permit request with a different account ' +
            'than the launcher; reconnect and retry. No permit was requested',
        );
      }
      let permitFetch;
      try {
        permitFetch = await fetchJson(`${CONFIG.permitApiBase}/permits`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(signedBody),
        });
      } catch (e) {
        // The request may have reached the API and issued before
        // the failure (pass 24): the 1-live slot may be burned
        // until expiry. Recovery below re-fetches the permit if
        // it exists; if recovery also fails, this error surfaces
        // instead of inviting an immediate retry that can only 409.
        const err = new Error(
          `permit request failed: ${e?.message ?? e}. A permit may ` +
            'already have been issued for this address; if so, ' +
            'retrying is refused while it is live (up to 24h)');
        err.permitRecoveryTrigger = true;
        throw err;
      }
      const { res, json } = permitFetch;
      if (!res.ok) {
        // json.error is {code, message} (pass 29): interpolating
        // it directly rendered "[object Object]" for every refusal.
        const err = new Error(
          `permit refused: ${formatApiError(json) ?? `HTTP ${res.status}`}`);
        // A live permit already exists for this launcher: it may
        // be this exact request from an earlier attempt whose
        // response never arrived — recoverable below. Any other
        // refusal is on the merits and surfaces directly.
        if (res.status === 409 &&
            apiErrorCode(json) === 'live_permit_exists') {
          err.permitRecoveryTrigger = true;
        }
        throw err;
      }
      // The API must not substitute params: validate the response
      // against exactly what the user typed before signing
      // anything. Fresh clock, not the nowSeconds captured before
      // two fetches (pass 24): each fetch may take up to
      // FETCH_TIMEOUT_MS, so the captured value could pass the
      // expiry-margin check for a permit already inside the
      // margin at decode time.
      try {
        issued = decodePermitIssueResponse(
          json, body, Math.floor(Date.now() / 1000));
      } catch (e) {
        // Pass 59: an expiry-window decode failure is NOT a
        // recovery trigger — recovery returns this same permit,
        // so recovering only burns the recovery rate bucket and
        // re-fails the same check. Surface it directly.
        if (e?.code === 'permit_expiry_out_of_range') {
          throw new Error(
            `permit response rejected: ${e.message}. Recovery ` +
              'would return the same permit, so it was not ' +
              'attempted; wait for the permit to expire or check ' +
              'the API clock, then launch again');
        }
        // Pass 54: a 201 whose body cannot be decoded (non-JSON,
        // truncated shape, substituted params) means the permit
        // was issued and its 1-live slot burned, exactly like the
        // transport-failure path above — the signature is
        // unrecoverable from this response. Recovery below
        // re-fetches it; if that fails, this error surfaces
        // instead of a bare decode error inviting a retry.
        const err = new Error(
          `permit response could not be decoded: ${e?.message ?? e}. ` +
            'A permit may already have been issued for this address; ' +
            'if so, retrying is refused while it is live (up to 24h)');
        err.permitRecoveryTrigger = true;
        throw err;
      }
    } catch (e) {
      if (!e?.permitRecoveryTrigger) throw e;
      originalPermitError = e;
    }
    if (originalPermitError) {
      // ONE recovery attempt, never a loop: a fresh PermitRecovery
      // proof (same fields/domain as the request proof, distinct
      // primary type so neither proof replays as the other) for
      // the identical params, POSTed in the same body shape. The
      // recovered permit goes through the same strict decoder
      // against the typed params as a fresh issuance. Any
      // recovery failure surfaces the ORIGINAL error — it is the
      // one that explains the state of the permit slot.
      log('permit request did not return a usable permit; a ' +
        'permit may already be live for this address. Attempting ' +
        'recovery once: sign a PermitRecovery proof for the same ' +
        'launch parameters to re-fetch the issued permit ' +
        '(no gas, authorizes nothing on chain)');
      try {
        await assertWallet();
        log(`sign permit recovery: "${name}" (${symbol}), supply ` +
          `${formatUnits(totalSupply)}, launcher ${account} ` +
          '(no gas, authorizes nothing on chain)');
        const recoveryDeadline =
          Math.floor(Date.now() / 1000) +
          OWNERSHIP_PROOF_DEFAULT_WINDOW_SECONDS;
        const recoveryArgs = {
          chainId: CONFIG.chainId,
          permitAddress: CONFIG.launchPermit,
          params: body,
          deadline: recoveryDeadline,
        };
        let recoverySignature;
        try {
          recoverySignature = await rpc('eth_signTypedData_v4', [
            account,
            JSON.stringify(permitRecoveryTypedData(recoveryArgs)),
          ]);
        } catch (e) {
          throw new Error(
            'wallet signature for permit recovery was not ' +
              `completed: ${String(e?.message ?? e).slice(0, 300)}`);
        }
        const recoveryBody = attachOwnershipProof(body, {
          deadline: recoveryDeadline,
          signature: recoverySignature,
        });
        if (
          recoverOwnershipSigner(
            permitRecoveryDigest(recoveryArgs),
            recoveryBody.ownershipSignature,
          ) !== account.toLowerCase()
        ) {
          throw new Error(
            'wallet signed permit recovery with a different ' +
              'account than the launcher; reconnect and retry');
        }
        const { res, json } = await fetchJson(
          `${CONFIG.permitApiBase}/permits/recover`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(recoveryBody),
          });
        if (!res.ok) {
          throw new Error(
            `permit recovery refused: ${formatApiError(json) ?? `HTTP ${res.status}`}`);
        }
        issued = decodePermitIssueResponse(
          json, body, Math.floor(Date.now() / 1000));
      } catch (recoveryError) {
        log(`permit recovery failed: ${
          String(recoveryError?.message ?? recoveryError).slice(0, 300)}`);
        throw originalPermitError;
      }
      issuedPermitCache = { key: cacheKey, issued };
      log(`permit recovered, log seq ${issued.logSeq}`);
    } else {
      issuedPermitCache = { key: cacheKey, issued };
      log(`permit issued, log seq ${issued.logSeq}`);
    }
  }
  // Final margin check on a fresh clock for both paths (pass 24):
  // the cached-permit checks above ran before the authority-pk
  // fetch, which can itself take up to FETCH_TIMEOUT_MS.
  if (
    issued.permit.expiry <=
    BigInt(Math.floor(Date.now() / 1000) + PERMIT_MIN_REMAINING_SECONDS)
  ) {
    throw new Error(
      'permit expires within 10 minutes; wait for it to expire, then launch again');
  }
  const data = encodeLaunch({
    authorityPk,
    params: issued.params,
    permit: issued.permit,
    signature: issued.signature,
  });
  // Summary before simulate/wallet (pass 52): launch calldata is
  // 84 KB the wallet cannot decode for the user.
  log(`launch "${issued.params.name}" (${issued.params.symbol}), ` +
    `supply ${formatUnits(issued.params.totalSupply)}, creator ${issued.params.creator}`);
  await simulate(CONFIG.launchpad, data);
  // Pass 59: re-check the shared pending slot immediately before
  // sending (the permit flow above can take minutes; without
  // Web Locks another tab could have sent meanwhile).
  await assertNoPendingTx();
  try {
    const hash = await send(CONFIG.launchpad, data);
    if (issuedPermitCache?.key === cacheKey) {
      issuedPermitCache.sentHash = hash;
    }
    // Pass 59: record the launch hash in the shared pending
    // slot too, so other tabs/flows block until it mines. Only
    // the hash record persists — never the permit signature.
    pendingTx = { label: 'launch', hash };
    writeStoredPendingTx(pendingTx);
    log('launch sent; wait for it to mine before launching again');
  } catch (e) {
    if (e?.txMayHaveBeenSent && issuedPermitCache?.key === cacheKey) {
      issuedPermitCache.sentUnknown = true;
    }
    throw e;
  }
}

function votingEndText(votingEnd) {
  // uint64 from RPC can exceed Date's range; toISOString would throw
  // RangeError and hide the whole proposal (pass 14).
  const ms = votingEnd * 1000n;
  return ms <= 253402300799999n
    ? new Date(Number(ms)).toISOString()
    : `unix ${votingEnd}`;
}

let takeoverProposal = null; // { id, ...decodeTakeoverProposal }

// Beneficiary inspection (pass 39): the contract cannot recognize
// another token's system contracts, so the page cross-checks the
// beneficiary against the factory registry before proposing,
// voting FOR, or executing. Optional getter probes may revert
// (an EOA or unrelated contract has no token()); registry reads
// are mandatory — if they fail, inspection fails and the caller
// decides whether that blocks (propose / FOR / execute) or only
// warns (load / AGAINST / withdraw stay usable).
async function optionalAddress(to, data, blockTag) {
  // Only a revert degrades to null (pass 51): the catch-all used
  // to swallow RPC timeouts / transport failures / malformed
  // returndata as "getter absent", so a flaky RPC could classify
  // a system contract as unrecognized and fail the pass-39
  // inspection open. Decode runs outside the try, so malformed
  // returndata always propagates.
  let raw;
  try {
    // Pass 54: pinned tag threaded through (see inspect below).
    raw = await call(to, data, blockTag);
  } catch (e) {
    if (isOptionalProbeRevert(e)) return null;
    throw e;
  }
  // Pass 52: an EOA answers eth_call with empty returndata, not
  // a revert; decodeOptionalAddress treats '0x' as getter-absent
  // (chain system addresses are short-circuited before probing,
  // since precompiles answer empty too) while non-empty
  // malformed returndata still throws.
  return decodeOptionalAddress(raw);
}

async function inspectTakeoverBeneficiary(beneficiary, distributor, blockTag) {
  // Pass 54: every probe reads at the caller's pinned block, so
  // the classification cannot mix registry state from two blocks
  // (e.g. distributorOf before a launch, token() after it). A
  // missing tag is a wiring bug — refuse rather than fall back to
  // unpinned 'latest' reads.
  if (!blockTag) throw new Error('beneficiary inspection needs a pinned block');
  // Pass 52: chain system contracts / precompiles block without
  // probing (TokenHub classified warn-only; precompiles answer
  // probes empty like an EOA). classify re-checks this itself.
  if (chainSystemAddressLabel(beneficiary)) {
    return classifyTakeoverBeneficiary({
      beneficiary, knownSystemAddresses: [], codePresent: false,
    });
  }
  // Pass 59: the shared config-known system set (pinned
  // contracts incl. launch deployer + F1600 helper, verifier
  // kernels, ML-DSA precompile, LP burn address) — one
  // definition shared with the launch creator guard and the
  // token-list decoder, instead of a hand-maintained copy that
  // was missing the launch deployer and burn address here.
  const knownSystemAddresses = [...deploymentSystemAddresses(CONFIG)];
  // Pass 52: a config-known system beneficiary blocks immediately
  // instead of after ~15 sequential probes, any of which timing
  // out turned the intended block into an 'unknown' error.
  if (knownSystemAddresses.some(
    (e) => e.address.toLowerCase() === beneficiary.toLowerCase())) {
    return classifyTakeoverBeneficiary({
      beneficiary, knownSystemAddresses, codePresent: true,
    });
  }
  // Factory-config addresses (platform / WBNB / LP recipient / ...)
  // are system beneficiaries too; resolve them from the factory
  // itself rather than pinning copies that could drift.
  for (const [getter, label] of [
    ['platform', 'the platform address'],
    ['pancakeFactory', 'the PancakeSwap factory'],
    ['wbnb', 'WBNB'],
    ['lpRecipient', 'the LP recipient (burn/locker)'],
    ['distributorDeployer', 'the distributor deployer'],
    ['launchpad', 'the launchpad'],
    ['takeover', 'the revenue takeover contract'],
    // Pass 54: factory deployer() — the address that wired the
    // stack; redirecting creator tax there classified as a plain
    // EOA before, now blocks like other system addresses.
    ['deployer', 'the factory deployer'],
  ]) {
    const address = decodeAddress(
      await call(CONFIG.tokenFactory, encodeAddressGetter(getter), blockTag),
      getter);
    knownSystemAddresses.push({ address, label });
  }
  const code = await rpcRead('eth_getCode', [beneficiary, blockTag]);
  // Never-used codeless address warning (pass 53): a predicted
  // future contract address looks exactly like a fresh EOA.
  const beneficiaryNonce = code === '0x'
    ? parseHexQuantity(
        await rpcRead('eth_getTransactionCount', [beneficiary, blockTag]),
        'eth_getTransactionCount')
    : null;
  // Cap is a sanity bound, not EIP-170 (pass 52): chain system
  // contracts exceed 24,576 B, and only presence matters here.
  if (typeof code !== 'string' || code.length > 2 + 262_144 * 2 ||
      !/^0x(?:[0-9a-fA-F]{2})*$/.test(code)) {
    throw new Error('beneficiary code lookup returned malformed data');
  }
  const currentBeneficiary = distributor
    ? decodeAddress(
        await call(
          distributor, encodeAddressGetter('creatorBeneficiary'), blockTag),
        'creatorBeneficiary')
    : null;
  const distributorForBeneficiary = decodeAddress(
    await call(CONFIG.tokenFactory, encodeDistributorOf(beneficiary), blockTag),
    'distributorOf');
  const beneficiaryToken = await optionalAddress(
    beneficiary, encodeAddressGetter('token'), blockTag);
  let distributorForBeneficiaryToken = null;
  let curveForBeneficiaryToken = null;
  let pairForBeneficiaryToken = null;
  if (beneficiaryToken && !/^0x0{40}$/.test(beneficiaryToken)) {
    distributorForBeneficiaryToken = decodeAddress(
      await call(
        CONFIG.tokenFactory, encodeDistributorOf(beneficiaryToken), blockTag),
      'distributorOf');
    curveForBeneficiaryToken = decodeAddress(
      await call(CONFIG.tokenFactory, encodeCurveOf(beneficiaryToken), blockTag),
      'curveOf');
    pairForBeneficiaryToken = decodeAddress(
      await call(CONFIG.tokenFactory, encodePairOf(beneficiaryToken), blockTag),
      'pairOf');
  }
  const pairTokens = [
    await optionalAddress(beneficiary, encodeAddressGetter('token0'), blockTag),
    await optionalAddress(beneficiary, encodeAddressGetter('token1'), blockTag),
  ];
  const pairForPairTokens = [];
  for (const token of pairTokens) {
    pairForPairTokens.push(token && !/^0x0{40}$/.test(token)
      ? decodeAddress(
          await call(CONFIG.tokenFactory, encodePairOf(token), blockTag),
          'pairOf')
      : null);
  }
  return classifyTakeoverBeneficiary({
    beneficiary,
    knownSystemAddresses,
    codePresent: code !== '0x',
    currentBeneficiary,
    distributorForBeneficiary,
    beneficiaryToken,
    distributorForBeneficiaryToken,
    curveForBeneficiaryToken,
    pairForBeneficiaryToken,
    pairTokens,
    pairForPairTokens,
    beneficiaryNonce,
  });
}

function showBeneficiaryRisk(risk) {
  $('takeoverBeneficiaryWarning').textContent =
    risk?.warning ? `Warning: ${risk.warning}.` : '';
}

function assertBeneficiarySafe(risk) {
  if (!risk || risk.kind === 'unknown') {
    throw new Error(
      'could not verify the takeover beneficiary against the factory ' +
        'registry; retry before sending');
  }
  if (risk.blocking) throw new Error(risk.warning);
  if (risk.warning) log(`Warning: ${risk.warning}.`);
}

async function takeoverPropose() {
  await assertNoPendingTx();
  await ensureWiringVerified();
  await assertWallet();
  const token = $('takeoverToken').value.trim();
  const beneficiary = $('takeoverBeneficiary').value.trim();
  const data = encodeTakeoverPropose(token, beneficiary);
  // Pass 54: registry read + beneficiary inspection at one fresh
  // pinned block (cf. curveSnapshot), not unpinned 'latest' reads
  // that can straddle a launch/registration between probes.
  const { blockTag } = await pinnedHead();
  const distributor = decodeAddress(
    await call(CONFIG.tokenFactory, encodeDistributorOf(token), blockTag),
    'distributorOf');
  if (/^0x0{40}$/.test(distributor)) {
    throw new Error('token is not launched by this factory');
  }
  const risk = await inspectTakeoverBeneficiary(
    beneficiary, distributor, blockTag);
  showBeneficiaryRisk(risk);
  assertBeneficiarySafe(risk);
  // Summary before simulate/wallet (pass 53, cf. vote).
  log(`propose takeover: token ${token}, new creator beneficiary ${beneficiary}`);
  await simulate(CONFIG.revenueTakeover, data);
  await guardedSend('takeover propose', CONFIG.revenueTakeover, data);
  log('takeover proposal sent; load latest after it mines to get its id');
}

async function takeoverLoad() {
  // The snapshot's token field becomes the vote flow's approve()
  // target; it must be read on the configured chain, not whatever
  // chain the wallet happens to be on (pass 16).
  await assertWallet();
  // Pass 59: verify wiring on load too, not only on the send
  // flows — a standalone Load rendered a snapshot from an
  // unverified stack that the user then reviewed and acted on.
  // Memoized, so vote/withdraw/execute reloads stay cheap.
  await ensureWiringVerified();
  // Pass 54: one fresh pinned block for the whole load — latest-id
  // resolution, proposal/status/needed/locked/side, the registry
  // bind and beneficiary inspection all read the same chain state.
  // Unpinned 'latest' reads could straddle votingEnd (status from
  // after, tallies from before) or a competing proposal, rendering
  // a snapshot that never existed; the pinned block's timestamp
  // also lets validateTakeoverSnapshot tie status to votingEnd.
  const { blockTag, blockTimestamp } = await pinnedHead();
  const typed = $('takeoverId').value.trim();
  let id;
  if (typed) {
    id = parseProposalId(typed);
  } else {
    const token = $('takeoverToken').value.trim();
    id = decodeUint256(
      await call(CONFIG.revenueTakeover, encodeTakeoverLatest(token), blockTag),
    );
    if (id === 0n) throw new Error('no takeover proposal for this token yet');
    $('takeoverId').value = id.toString();
  }
  const t = CONFIG.revenueTakeover;
  const proposal = decodeTakeoverProposal(
    await call(t, encodeTakeoverProposal(id), blockTag),
  );
  const status = decodeTakeoverStatus(
    await call(t, encodeTakeoverStatus(id), blockTag));
  const needed = decodeUint256(
    await call(t, encodeTakeoverForVotesNeeded(id), blockTag),
  );
  const locked = decodeUint256(
    await call(t, encodeTakeoverLockedOf(id, account), blockTag),
  );
  const side =
    locked > 0n
      ? decodeBool(await call(t, encodeTakeoverVotedFor(id, account), blockTag))
        ? 'FOR'
        : 'AGAINST'
      : 'none';
  // The reads are separate eth_calls at one pinned block; refuse
  // to render or act on a snapshot that cannot exist on chain
  // (pass 15, time-tied in pass 54).
  const bar = validateTakeoverSnapshot(
    { proposal, status, needed, locked, blockTimestamp });
  // Pass 52: bind the snapshot to the factory registry. The
  // proposal's token becomes vote's approve() target and its
  // distributor feeds beneficiary inspection; a wrong-stack or
  // inconsistent snapshot must not point either at contracts the
  // registry does not name for this token.
  const registeredDistributor = decodeAddress(
    await call(CONFIG.tokenFactory, encodeDistributorOf(proposal.token), blockTag),
    'distributorOf');
  if (registeredDistributor.toLowerCase() !== proposal.distributor.toLowerCase()) {
    throw new Error(
      'proposal distributor does not match the factory registry for its token; refusing to load');
  }
  let beneficiaryRisk;
  try {
    beneficiaryRisk = await inspectTakeoverBeneficiary(
      proposal.beneficiary, proposal.distributor, blockTag);
  } catch {
    // Load / AGAINST / withdraw must stay usable when inspection
    // cannot run; vote-FOR and execute re-check and refuse unknown.
    beneficiaryRisk = Object.freeze({
      kind: 'unknown', label: 'unverified', blocking: false,
      warning: 'could not verify the beneficiary against the factory registry',
    });
  }
  showBeneficiaryRisk(beneficiaryRisk);
  takeoverProposal = {
    id, ...proposal, status, needed, locked, barMet: bar, beneficiaryRisk,
    blockTag, blockTimestamp,
  };
  // Align the token field with the displayed proposal (pass 51):
  // vote/withdraw/execute refuse when fields disagree with the
  // snapshot, so loading by id must not leave a stale token (the
  // demo default) in the box to trip that guard.
  $('takeoverToken').value = proposal.token;
  $('takeoverInfo').textContent =
    `#${id} ${status} — token ${proposal.token}, beneficiary ` +
    `${proposal.beneficiary}, FOR ${formatUnits(proposal.forVotes)} / ` +
    `needed ${formatUnits(needed)} (35% of supply), AGAINST ` +
    `${formatUnits(proposal.againstVotes)}, bar ${bar ? 'met' : 'not met'}, ` +
    `voting ends ${votingEndText(proposal.votingEnd)}, ` +
    `your lock ${formatUnits(locked)} (${side})`;
  return takeoverProposal;
}

// Act only on the proposal on screen (pass 51): vote/withdraw/
// execute reload by the id/token fields, so an edited id box (or
// a token picked via "Use for takeover" without loading) used to
// retarget the action at a proposal the user never reviewed.
// Check the displayed snapshot against the fields BEFORE the
// reload — takeoverLoad writes the resolved id back into the
// field, which would erase the mismatch.
function assertTakeoverSnapshotCurrent() {
  assertTakeoverFieldsMatchSnapshot(takeoverProposal, {
    idText: $('takeoverId').value,
    tokenText: $('takeoverToken').value,
  });
}

async function takeoverVote(support) {
  await assertNoPendingTx();
  await ensureWiringVerified();
  assertTakeoverSnapshotCurrent();
  const proposal = await takeoverLoad(); // fresh state + recorded side
  // Gate before approve(): voting on a closed proposal must not
  // leave a live allowance behind (pass 15).
  assertTakeoverAction('vote', proposal);
  if (support) assertBeneficiarySafe(proposal.beneficiaryRisk);
  const amount = parseUnits($('takeoverAmount').value);
  if (amount <= 0n) throw new Error('vote amount must be positive');
  // Pass 54: balance / locked / recorded side / allowance at one
  // fresh pinned block, so the side check and the approve decision
  // cannot straddle another vote or transfer.
  const { blockTag } = await pinnedHead();
  const balance = decodeUint256(
    await call(proposal.token, encodeBalanceOf(account), blockTag),
  );
  if (balance < amount) {
    throw new Error(
      `vote amount ${formatUnits(amount)} exceeds your token balance ${formatUnits(balance)}`,
    );
  }
  const locked = decodeUint256(
    await call(
      CONFIG.revenueTakeover,
      encodeTakeoverLockedOf(proposal.id, account),
      blockTag,
    ),
  );
  if (locked > 0n) {
    const recorded = decodeBool(
      await call(
        CONFIG.revenueTakeover,
        encodeTakeoverVotedFor(proposal.id, account),
        blockTag,
      ),
    );
    if (recorded !== support) {
      throw new Error(
        `already locked on the ${recorded ? 'FOR' : 'AGAINST'} side; ` +
          'switching sides is not allowed',
      );
    }
  }
  const allowance = decodeUint256(
    await call(
      proposal.token,
      encodeAllowance(account, CONFIG.revenueTakeover),
      blockTag,
    ),
  );
  if (allowance < amount) {
    const approveData = encodeApprove(CONFIG.revenueTakeover, amount);
    // Pass 54: pre-sign approve summary + persistence warning
    // (cf. sell approve).
    log(`approve spender ${CONFIG.revenueTakeover} to spend ` +
      `${formatUnits(amount)} of token ${proposal.token}`);
    await simulate(proposal.token, approveData);
    await guardedSend('takeover vote approve', proposal.token, approveData);
    log('approve sent; the allowance stays live until spent or ' +
      'revoked — wait for it to mine, then vote again');
    return;
  }
  // Summary before simulate/wallet (pass 52, cf. min-out log):
  // the wallet popup does not decode vote calldata, and a
  // mistyped amount locks tokens until voting ends.
  log(`vote ${support ? 'FOR' : 'AGAINST'} proposal #${proposal.id}: ` +
    `lock ${formatUnits(amount)} of token ${proposal.token}, ` +
    `beneficiary ${proposal.beneficiary}`);
  const data = encodeTakeoverVote(proposal.id, support, amount);
  await simulate(CONFIG.revenueTakeover, data);
  await guardedSend('takeover vote', CONFIG.revenueTakeover, data);
}

async function takeoverWithdraw() {
  await assertNoPendingTx();
  await ensureWiringVerified();
  assertTakeoverSnapshotCurrent();
  const proposal = await takeoverLoad();
  assertTakeoverAction('withdraw', proposal);
  // Pass 54: pre-sign summary — proposal id + locked amount being
  // released (the wallet popup does not decode withdraw calldata).
  log(`withdraw proposal #${proposal.id}: unlock ` +
    `${formatUnits(proposal.locked)} of token ${proposal.token}`);
  const data = encodeTakeoverWithdraw(proposal.id);
  await simulate(CONFIG.revenueTakeover, data);
  await guardedSend('takeover withdraw', CONFIG.revenueTakeover, data);
}

async function takeoverExecute() {
  await assertNoPendingTx();
  await ensureWiringVerified();
  assertTakeoverSnapshotCurrent();
  const proposal = await takeoverLoad();
  // Status Executable already implies bar met + timelock over +
  // window open; passed() alone is true during the timelock, when
  // execute() still reverts (pass 15).
  assertTakeoverAction('execute', proposal);
  assertBeneficiarySafe(proposal.beneficiaryRisk);
  // Summary before simulate/wallet (pass 53, cf. vote).
  log(`execute takeover proposal #${proposal.id}: token ${proposal.token}, ` +
    `creator beneficiary becomes ${proposal.beneficiary}`);
  const data = encodeTakeoverExecute(proposal.id);
  await simulate(CONFIG.revenueTakeover, data);
  await guardedSend('takeover execute', CONFIG.revenueTakeover, data);
}

async function loadTokens() {
  if (!CONFIG.permitApiBase) {
    throw new Error('permit API not hosted yet (config.permitApiBase empty)');
  }
  // Pass 56: clear any previous list up front. A failed reload
  // (API lying, RPC down, chain switched) used to leave the old
  // entries and their "chain-verified" note on screen, buttons
  // re-enabled by the action wrapper — indistinguishable from a
  // successful refresh.
  $('tokenList').replaceChildren();
  $('tokenListNote').textContent = 'Loading token list (unverified)…';
  // Chain verification reads through the wallet RPC (pass 55),
  // so the wallet must be connected and on the configured chain
  // before any list is fetched or rendered.
  await assertWallet();
  await ensureWiringVerified();
  // Latest-window walk (pass 56): the index is ascending, so
  // collecting from offset 0 under the verification cap froze
  // the listing on the oldest tokens once the cap was passed.
  // The core collector probes the count, fetches the tail
  // window, rejects a count that moves mid-walk and cross-page
  // duplicates, and reports how many older entries are omitted.
  // The cap is the verification cap (pass 55): entries past it
  // are never rendered unverified.
  const { tokens, count, truncated, omitted } =
    await collectLatestTokenPages(
    async (after, limit) => {
      const { res, json } = await fetchJson(
        `${CONFIG.permitApiBase}/tokens?after=${after}&limit=${limit}`,
      );
      if (!res.ok) {
        throw new Error(
          `token list unavailable: ${formatApiError(json) ?? `HTTP ${res.status}`}`);
      }
      return json;
    },
    {
      chainId: CONFIG.chainId,
      permitAddress: CONFIG.launchPermit,
      pageSize: TOKEN_LIST_VERIFY_CAP,
      maxTokens: TOKEN_LIST_VERIFY_CAP,
      // Pass 54: a listed token/creator equal to any deployment
      // system contract is fabricated index output; refuse it in
      // the decoder instead of rendering a copycat entry.
      // Pass 59: the complete shared set — verifier kernels,
      // F1600 helper, and the burn address included, which the
      // hand-maintained list here was missing.
      systemAddresses:
        deploymentSystemAddresses(CONFIG).map((e) => e.address),
    },
  );
  // Pass 56: the fetch above can take seconds; a chain/account
  // switch during it must not let verification run against a
  // different chain's same-address contracts and still render
  // as "chain-verified". Re-assert after collecting and again
  // after verifying, before anything renders.
  await assertWallet();
  // Chain-verify every entry at one pinned block before
  // rendering anything (pass 55): isLaunchedToken + tokenOf +
  // name/symbol/creator must all agree with the API's assertion,
  // or the whole list is refused. A compromised API can no
  // longer substitute a copycat address under a real name.
  const { blockTag } = await pinnedHead();
  const pinnedBlock = BigInt(blockTag);
  await verifyTokenListOnChain(
    tokens,
    (to, data) => call(to, data, blockTag),
    { launchpad: CONFIG.launchpad, pinnedBlock },
  );
  // Pass 56: anchor the API's claimed count on chain. Entries
  // verify individually, but count/completeness were pure API
  // assertion (a compromised API could omit tokens or inflate
  // the total). factory.tokenCount() at the same pinned block
  // bounds it: claiming more launches than the chain has
  // refuses the list; claiming fewer is index lag, said aloud.
  const chainCount = decodeUint256(
    await call(CONFIG.tokenFactory, SELECTORS.factoryTokenCount, blockTag));
  if (BigInt(count) > chainCount) {
    throw new Error(
      `token list claims ${count} launch(es) but the factory ` +
      `reports ${chainCount} at block ${pinnedBlock}; refusing ` +
      'to render (API ahead of chain or RPC lag — retry)');
  }
  await assertWallet();
  const verifiedBlock = pinnedBlock.toString();
  const list = $('tokenList');
  list.replaceChildren();
  // Name/symbol are attacker-controlled: textContent only, never HTML.
  // Newest first (pass 56): tokens arrive ascending.
  for (const t of [...tokens].reverse()) {
    const li = document.createElement('li');
    li.textContent = `${t.name} (${t.symbol}) — ${t.token} — block ${t.blockNumber}`;
    const use = document.createElement('button');
    use.textContent = 'Use for takeover';
    // Born disabled while an action is in flight (pass 29): the
    // action wrapper disables buttons that exist at click time,
    // but these are created mid-action and stayed clickable,
    // breaking the pass-24 input lock. The wrapper re-enables
    // everything when the action finishes.
    use.disabled = actionInFlight;
    use.addEventListener('click', () => {
      $('takeoverToken').value = t.token;
      // Pass 51: picking a token invalidates the displayed
      // proposal — clear the snapshot, id field, and info (and
      // its beneficiary warning) so a vote cannot act on the
      // previous token's proposal still on screen.
      takeoverProposal = null;
      $('takeoverId').value = '';
      $('takeoverInfo').textContent = '';
      showBeneficiaryRisk(null);
    });
    li.append(' ', use);
    list.append(li);
  }
  // Say what was verified, and what truncation hides (pass 55/56):
  // shown entries are chain-verified at the pinned block; older
  // entries past the verification cap are not shown at all, and
  // an index behind the factory count is flagged as lag.
  $('tokenListNote').textContent =
    (count === 0
      ? 'No tokens in the index yet.'
      : truncated
        ? `Showing latest ${tokens.length} of ${count} token(s); ` +
          `${omitted} older token(s) past the verification cap ` +
          'are not shown.'
        : `${count} token(s) launched.`) +
    (chainCount > BigInt(count)
      ? ` Index may lag: factory reports ${chainCount} launch(es) ` +
        `at block ${verifiedBlock}.`
      : '') +
    (count === 0
      ? ''
      : ` Shown entries chain-verified at block ${verifiedBlock} ` +
        '(launchpad registry + name/symbol/creator).');
}

const ACTION_BUTTONS = [
  ['connect', connect],
  ['loadTokens', loadTokens],
  ['quoteBuy', quoteBuy],
  ['buy', buy],
  ['quoteSell', quoteSell],
  ['sell', sell],
  ['launch', launch],
  ['takeoverPropose', takeoverPropose],
  ['takeoverLoad', takeoverLoad],
  ['takeoverVoteFor', () => takeoverVote(true)],
  ['takeoverVoteAgainst', () => takeoverVote(false)],
  ['takeoverWithdraw', takeoverWithdraw],
  ['takeoverExecute', takeoverExecute],
];
// Serialize ALL actions, not just the clicked button (pass 15):
// Vote FOR + Vote AGAINST, Withdraw + Execute, or Buy + Sell in
// parallel would race two wallet transactions against the same
// state, and the loser reverts on chain at the user's gas cost.
// Inputs and dynamically created buttons are disabled too
// (pass 24): several flows read fields after an await (vote
// amount after takeoverLoad, slippage after the quote), and the
// token list's "Use for takeover" buttons were clickable
// mid-action, so editing/clicking during a wallet prompt could
// change what the in-flight action sends.
async function runAction(fn) {
  if (actionInFlight) return;
  actionInFlight = true;
  for (const c of document.querySelectorAll('button, input')) {
    c.disabled = true;
  }
  try {
    await fn();
  } catch (e) {
    fail(e?.message ?? e);
  } finally {
    actionInFlight = false;
    // Re-query: loadTokens creates new buttons during the action.
    for (const c of document.querySelectorAll('button, input')) {
      c.disabled = false;
    }
  }
}

// Multi-tab serialization (pass 59): actionInFlight only
// serializes one tab. Two tabs could run actions concurrently
// and double-send (e.g. the same launch permit, or a buy in
// each tab against the same quote). A Web Lock held for the
// whole action makes the second tab refuse immediately with a
// clear message instead of queueing a stale click behind a
// wallet prompt. Where Web Locks are unsupported (or the lock
// request itself fails before the action starts), fall back to
// the in-page lock plus the shared pending-tx record — degraded,
// never silently unguarded, and the fallback is logged once.
let webLocksWarned = false;
async function runActionSerialized(fn) {
  const locks = navigator.locks;
  if (!locks || typeof locks.request !== 'function') {
    if (!webLocksWarned) {
      webLocksWarned = true;
      log('warning: Web Locks unsupported in this browser; ' +
        'actions are serialized in this tab only — do not act ' +
        'from another tab at the same time');
    }
    return runAction(fn);
  }
  let entered = false;
  try {
    await locks.request(
      'pqlaunch-action', { ifAvailable: true }, async (lock) => {
        entered = true;
        if (!lock) {
          fail('another tab is running an action; wait for it to ' +
            'finish there, then retry here');
          return;
        }
        await runAction(fn);
      });
  } catch (e) {
    if (entered) throw e;
    // The lock request failed before the action started (the
    // action itself catches its own errors in runAction, so a
    // rejection here with entered=false ran nothing): fall back
    // rather than strand every button.
    if (!webLocksWarned) {
      webLocksWarned = true;
      log(`warning: Web Lock request failed (${e?.message ?? e}); ` +
        'actions are serialized in this tab only');
    }
    return runAction(fn);
  }
}

for (const [id, fn] of ACTION_BUTTONS) {
  $(id).addEventListener('click', () => {
    runActionSerialized(fn).catch((e) => fail(e?.message ?? e));
  });
}
if (!CONFIG.permitApiBase) {
  $('launchNote').textContent =
    'Launch disabled: permit API not hosted yet.';
  $('tokenListNote').textContent =
    'Token list unavailable: permit API not hosted yet.';
}
$('takeoverToken').value = CONFIG.demoToken;
log(`PQLaunch frontend — ${CONFIG.chainName}, demo curve PQT`);
