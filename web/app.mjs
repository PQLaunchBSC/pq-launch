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
  collectTokenPages,
  decodePermitIssueResponse,
  PERMIT_MIN_REMAINING_SECONDS,
  validateQuoteBuy,
  validateQuoteSell,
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

function log(msg) {
  const el = $('log');
  el.textContent += `${msg}\n`;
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
  // control chars so a hostile RPC error cannot flood the log.
  // Bidi/zero-width controls too (pass 35, cf. formatApiError in
  // pass 33): a wallet/RPC error carrying U+202E could visually
  // reorder the log line into a fake success message.
  // Slice before stripping (pass 42) so a megabyte wallet error is
  // not regex-scanned whole, and strip the full pass-27 invisible
  // set — U+061C (Arabic letter mark), U+2028/2029, U+2060-2064
  // and friends reorder/break the log line the same way U+202E
  // does, but were missing here.
  const text = String(msg ?? 'unknown error')
    .slice(0, 2000)
    .replace(/[\u0000-\u001f\u007f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u206f\u2800\u3164\ufeff\uffa0]/g, ' ')
    .slice(0, 500);
  log(`Error: ${text}`);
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

async function call(to, data) {
  // from is mandatory: quotes are caller-dependent (see header).
  return rpcRead('eth_call', [{ from: account, to, data }, 'latest']);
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
  const tx = { from: account, to, data };
  if (valueWei > 0n) tx.value = '0x' + valueWei.toString(16);
  // A wallet rejection means nothing was sent; a malformed hash
  // after a resolved send means a tx may exist that this page
  // cannot track. Tag the latter (pass 24) so callers with retry
  // state (the launch permit cache) can refuse blind reuse.
  const rawHash = await rpc('eth_sendTransaction', [tx]);
  let hash;
  try {
    hash = validateTxHash(rawHash);
  } catch (e) {
    e.txMayHaveBeenSent = true;
    throw e;
  }
  log(`tx sent: ${hash}`);
  return hash;
}

// Preflight a state-changing call with eth_call before asking the
// wallet to send it: an honest RPC revert here (cooldown, unknown
// token, voting closed) costs nothing, the same revert on chain
// costs gas. Simulation success guarantees nothing — state can move
// before the tx mines — it only filters guaranteed failures.
async function simulate(to, data, valueWei = 0n) {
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
// Largest legitimate body is the token list (5,000 capped entries);
// authority-pk is ~76 KB of hex. Cap well above both so a hostile /
// misconfigured API cannot freeze the tab with an unbounded body
// (the decoders' caps only run after a full parse), and time out so
// a hanging endpoint does not leave the button disabled forever.
const FETCH_MAX_BYTES = 4 * 1024 * 1024;

async function fetchJson(url, options) {
  const res = await fetch(url, {
    ...options,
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
  $('account').textContent = account;
  log(`connected ${account} on chain ${CONFIG.chainId} (${CONFIG.chainName})`);
}

async function quoteBuy() {
  // Assert before reading, not just before sending (pass 16): a
  // quote read on the wrong chain must never become a min-out.
  await assertWallet();
  const bnbIn = parseUnits($('buyBnb').value);
  const q = validateQuoteBuy(
    decodeQuoteBuy(await call(CONFIG.demoCurve, encodeQuoteBuy(bnbIn))),
    bnbIn,
  );
  $('buyQuote').textContent =
    `net out ${formatUnits(q.netOut)} PQT` +
    (q.refund > 0n ? `, refund ${formatUnits(q.refund)} BNB (graduation)` : '');
  return { bnbIn, q };
}

async function buy() {
  const { bnbIn, q } = await quoteBuy(); // fresh quote, never stale UI
  const minNetOut = slippageMinOut(q.netOut, slippageBps());
  const data = encodeBuy(minNetOut);
  await simulate(CONFIG.demoCurve, data, bnbIn);
  await send(CONFIG.demoCurve, data, bnbIn);
}

async function quoteSell() {
  await assertWallet();
  const grossIn = parseUnits($('sellAmt').value);
  const q = validateQuoteSell(
    decodeQuoteSell(await call(CONFIG.demoCurve, encodeQuoteSell(grossIn))),
    grossIn,
  );
  $('sellQuote').textContent = `BNB out ${formatUnits(q.bnbOut)}`;
  return { grossIn, q };
}

async function sell() {
  const { grossIn, q } = await quoteSell();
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
    await simulate(CONFIG.demoToken, approveData);
    await send(CONFIG.demoToken, approveData);
    log('approve sent; wait for it to mine, then sell again');
    return;
  }
  const minBnbOut = slippageMinOut(q.bnbOut, slippageBps());
  const data = encodeSell(grossIn, minBnbOut);
  await simulate(CONFIG.demoCurve, data);
  await send(CONFIG.demoCurve, data);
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
  if (!CONFIG.permitApiBase) {
    throw new Error('permit API not hosted yet (config.permitApiBase empty)');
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
    const receiptState = validateTxReceipt(
      await rpcRead('eth_getTransactionReceipt', [sentHash]),
      sentHash,
    );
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
    await assertWallet();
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
      // The request may have reached the API and issued before the
      // failure (pass 24): the signature is then unrecoverable and
      // the 1-live slot is burned until expiry. Say so instead of
      // inviting an immediate retry that can only 409.
      throw new Error(
        `permit request failed: ${e?.message ?? e}. A permit may ` +
          'already have been issued for this address; if so, ' +
          'retrying is refused while it is live (up to 24h)');
    }
    const { res, json } = permitFetch;
    if (!res.ok) {
      // json.error is {code, message} (pass 29): interpolating it
      // directly rendered "[object Object]" for every refusal.
      throw new Error(`permit refused: ${formatApiError(json) ?? `HTTP ${res.status}`}`);
    }
    // The API must not substitute params: validate the response
    // against exactly what the user typed before signing anything.
    // Fresh clock, not the nowSeconds captured before two fetches
    // (pass 24): each fetch may take up to FETCH_TIMEOUT_MS, so the
    // captured value could pass the expiry-margin check for a
    // permit already inside the margin at decode time.
    issued = decodePermitIssueResponse(
      json, body, Math.floor(Date.now() / 1000));
    issuedPermitCache = { key: cacheKey, issued };
    log(`permit issued, log seq ${issued.logSeq}`);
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
  await simulate(CONFIG.launchpad, data);
  try {
    const hash = await send(CONFIG.launchpad, data);
    if (issuedPermitCache?.key === cacheKey) {
      issuedPermitCache.sentHash = hash;
    }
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
async function optionalAddress(to, data) {
  try {
    return decodeAddress(await call(to, data));
  } catch {
    return null;
  }
}

async function inspectTakeoverBeneficiary(beneficiary, distributor) {
  const knownSystemAddresses = [
    { address: CONFIG.launchpad, label: 'the launchpad' },
    { address: CONFIG.launchPermit, label: 'the launch permit contract' },
    { address: CONFIG.revenueTakeover, label: 'the revenue takeover contract' },
    { address: CONFIG.tokenFactory, label: 'the token factory' },
    { address: CONFIG.verifier, label: 'the ML-DSA verifier' },
    { address: CONFIG.distributorDeployer, label: 'the distributor deployer' },
    { address: CONFIG.demoToken, label: 'the demo token' },
    { address: CONFIG.demoCurve, label: 'the demo bonding curve' },
  ];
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
  ]) {
    const address = decodeAddress(
      await call(CONFIG.tokenFactory, encodeAddressGetter(getter)), getter);
    knownSystemAddresses.push({ address, label });
  }
  const code = await rpcRead('eth_getCode', [beneficiary, 'latest']);
  if (typeof code !== 'string' || code.length > 2 + 24_576 * 2 ||
      !/^0x(?:[0-9a-fA-F]{2})*$/.test(code)) {
    throw new Error('beneficiary code lookup returned malformed data');
  }
  const currentBeneficiary = distributor
    ? decodeAddress(
        await call(distributor, encodeAddressGetter('creatorBeneficiary')),
        'creatorBeneficiary')
    : null;
  const distributorForBeneficiary = decodeAddress(
    await call(CONFIG.tokenFactory, encodeDistributorOf(beneficiary)),
    'distributorOf');
  const beneficiaryToken = await optionalAddress(
    beneficiary, encodeAddressGetter('token'));
  let distributorForBeneficiaryToken = null;
  let curveForBeneficiaryToken = null;
  let pairForBeneficiaryToken = null;
  if (beneficiaryToken && !/^0x0{40}$/.test(beneficiaryToken)) {
    distributorForBeneficiaryToken = decodeAddress(
      await call(CONFIG.tokenFactory, encodeDistributorOf(beneficiaryToken)),
      'distributorOf');
    curveForBeneficiaryToken = decodeAddress(
      await call(CONFIG.tokenFactory, encodeCurveOf(beneficiaryToken)),
      'curveOf');
    pairForBeneficiaryToken = decodeAddress(
      await call(CONFIG.tokenFactory, encodePairOf(beneficiaryToken)),
      'pairOf');
  }
  const pairTokens = [
    await optionalAddress(beneficiary, encodeAddressGetter('token0')),
    await optionalAddress(beneficiary, encodeAddressGetter('token1')),
  ];
  const pairForPairTokens = [];
  for (const token of pairTokens) {
    pairForPairTokens.push(token && !/^0x0{40}$/.test(token)
      ? decodeAddress(
          await call(CONFIG.tokenFactory, encodePairOf(token)), 'pairOf')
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
  await assertWallet();
  const token = $('takeoverToken').value.trim();
  const beneficiary = $('takeoverBeneficiary').value.trim();
  const data = encodeTakeoverPropose(token, beneficiary);
  const distributor = decodeAddress(
    await call(CONFIG.tokenFactory, encodeDistributorOf(token)),
    'distributorOf');
  if (/^0x0{40}$/.test(distributor)) {
    throw new Error('token is not launched by this factory');
  }
  const risk = await inspectTakeoverBeneficiary(beneficiary, distributor);
  showBeneficiaryRisk(risk);
  assertBeneficiarySafe(risk);
  await simulate(CONFIG.revenueTakeover, data);
  await send(CONFIG.revenueTakeover, data);
  log('takeover proposal sent; load latest after it mines to get its id');
}

async function takeoverLoad() {
  // The snapshot's token field becomes the vote flow's approve()
  // target; it must be read on the configured chain, not whatever
  // chain the wallet happens to be on (pass 16).
  await assertWallet();
  const typed = $('takeoverId').value.trim();
  let id;
  if (typed) {
    id = parseProposalId(typed);
  } else {
    const token = $('takeoverToken').value.trim();
    id = decodeUint256(
      await call(CONFIG.revenueTakeover, encodeTakeoverLatest(token)),
    );
    if (id === 0n) throw new Error('no takeover proposal for this token yet');
    $('takeoverId').value = id.toString();
  }
  const t = CONFIG.revenueTakeover;
  const proposal = decodeTakeoverProposal(
    await call(t, encodeTakeoverProposal(id)),
  );
  const status = decodeTakeoverStatus(await call(t, encodeTakeoverStatus(id)));
  const needed = decodeUint256(
    await call(t, encodeTakeoverForVotesNeeded(id)),
  );
  const locked = decodeUint256(
    await call(t, encodeTakeoverLockedOf(id, account)),
  );
  const side =
    locked > 0n
      ? decodeBool(await call(t, encodeTakeoverVotedFor(id, account)))
        ? 'FOR'
        : 'AGAINST'
      : 'none';
  // The four reads are separate eth_calls; refuse to render or act
  // on a snapshot that cannot exist on chain (pass 15).
  const bar = validateTakeoverSnapshot({ proposal, status, needed, locked });
  let beneficiaryRisk;
  try {
    beneficiaryRisk = await inspectTakeoverBeneficiary(
      proposal.beneficiary, proposal.distributor);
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
  };
  $('takeoverInfo').textContent =
    `#${id} ${status} — token ${proposal.token}, beneficiary ` +
    `${proposal.beneficiary}, FOR ${formatUnits(proposal.forVotes)} / ` +
    `needed ${formatUnits(needed)} (35% of supply), AGAINST ` +
    `${formatUnits(proposal.againstVotes)}, bar ${bar ? 'met' : 'not met'}, ` +
    `voting ends ${votingEndText(proposal.votingEnd)}, ` +
    `your lock ${formatUnits(locked)} (${side})`;
  return takeoverProposal;
}

async function takeoverVote(support) {
  const proposal = await takeoverLoad(); // fresh state + recorded side
  // Gate before approve(): voting on a closed proposal must not
  // leave a live allowance behind (pass 15).
  assertTakeoverAction('vote', proposal);
  if (support) assertBeneficiarySafe(proposal.beneficiaryRisk);
  const amount = parseUnits($('takeoverAmount').value);
  if (amount <= 0n) throw new Error('vote amount must be positive');
  const balance = decodeUint256(
    await call(proposal.token, encodeBalanceOf(account)),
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
    ),
  );
  if (locked > 0n) {
    const recorded = decodeBool(
      await call(
        CONFIG.revenueTakeover,
        encodeTakeoverVotedFor(proposal.id, account),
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
    ),
  );
  if (allowance < amount) {
    const approveData = encodeApprove(CONFIG.revenueTakeover, amount);
    await simulate(proposal.token, approveData);
    await send(proposal.token, approveData);
    log('approve sent; wait for it to mine, then vote again');
    return;
  }
  const data = encodeTakeoverVote(proposal.id, support, amount);
  await simulate(CONFIG.revenueTakeover, data);
  await send(CONFIG.revenueTakeover, data);
}

async function takeoverWithdraw() {
  const proposal = await takeoverLoad();
  assertTakeoverAction('withdraw', proposal);
  const data = encodeTakeoverWithdraw(proposal.id);
  await simulate(CONFIG.revenueTakeover, data);
  await send(CONFIG.revenueTakeover, data);
}

async function takeoverExecute() {
  const proposal = await takeoverLoad();
  // Status Executable already implies bar met + timelock over +
  // window open; passed() alone is true during the timelock, when
  // execute() still reverts (pass 15).
  assertTakeoverAction('execute', proposal);
  assertBeneficiarySafe(proposal.beneficiaryRisk);
  const data = encodeTakeoverExecute(proposal.id);
  await simulate(CONFIG.revenueTakeover, data);
  await send(CONFIG.revenueTakeover, data);
}

async function loadTokens() {
  if (!CONFIG.permitApiBase) {
    throw new Error('permit API not hosted yet (config.permitApiBase empty)');
  }
  // Paged walk (pass 18): the API bounds each page; the core
  // collector rejects a looping cursor, a count that moves
  // mid-walk, and cross-page duplicates, and reports truncation
  // past the render cap explicitly instead of hiding the tail.
  const { tokens, count, truncated } = await collectTokenPages(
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
    { chainId: CONFIG.chainId, permitAddress: CONFIG.launchPermit },
  );
  const list = $('tokenList');
  list.replaceChildren();
  // Name/symbol are attacker-controlled: textContent only, never HTML.
  for (const t of tokens) {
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
    });
    li.append(' ', use);
    list.append(li);
  }
  $('tokenListNote').textContent =
    count === 0
      ? 'No tokens launched yet.'
      : truncated
        ? `Showing first ${tokens.length} of ${count} token(s) launched.`
        : `${count} token(s) launched.`;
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
for (const [id, fn] of ACTION_BUTTONS) {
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
  $(id).addEventListener('click', async () => {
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
