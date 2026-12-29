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
  decodeQuoteBuy,
  decodeQuoteSell,
  decodeUint256,
  applySlippageBps,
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
  encodeTakeoverPassed,
  encodeTakeoverForVotesNeeded,
  encodeTakeoverLockedOf,
  encodeTakeoverVotedFor,
  decodeTakeoverProposal,
  decodeTakeoverStatus,
  decodeBool,
  takeoverBarMet,
  decodeTokenListResponse,
  decodePermitIssueResponse,
} from '../tools/frontend_core.mjs';
import { CONFIG } from './config.mjs';

const $ = (id) => document.getElementById(id);
let account = null;

function log(msg) {
  $('log').textContent += `${msg}\n`;
}

function fail(msg) {
  log(`Error: ${msg}`);
}

async function rpc(method, params) {
  if (!window.ethereum) throw new Error('no EIP-1193 wallet found');
  return window.ethereum.request({ method, params });
}

async function call(to, data) {
  // from is mandatory: quotes are caller-dependent (see header).
  return rpc('eth_call', [{ from: account, to, data }, 'latest']);
}

// Re-check chain + selected account immediately before every send.
// connect() checked once, but the user can switch network/account in
// the wallet afterwards; without this, buy() would send real BNB to
// the Chapel curve address on whatever chain is now selected.
async function assertWallet() {
  requireAccount();
  const chainId = Number(await rpc('eth_chainId', []));
  if (chainId !== CONFIG.chainId) {
    throw new Error(
      `wallet is on chain ${chainId}, need ${CONFIG.chainId} (${CONFIG.chainName}); ` +
        'switch network and retry',
    );
  }
  const accounts = await rpc('eth_accounts', []);
  if (!accounts[0] || accounts[0].toLowerCase() !== account.toLowerCase()) {
    throw new Error('wallet account changed; reconnect and retry');
  }
}

async function send(to, data, valueWei = 0n) {
  await assertWallet();
  const tx = { from: account, to, data };
  if (valueWei > 0n) tx.value = '0x' + valueWei.toString(16);
  const hash = await rpc('eth_sendTransaction', [tx]);
  log(`tx sent: ${hash}`);
  return hash;
}

function requireAccount() {
  if (!account) throw new Error('connect wallet first');
}

// Permit API errors are JSON ({error: code}); a proxy/hosting failure
// may return HTML instead. Parse defensively so the user sees the
// HTTP status, not an opaque JSON SyntaxError.
async function fetchJson(url, options) {
  const res = await fetch(url, options);
  let json = null;
  try {
    json = await res.json();
  } catch {
    json = null;
  }
  return { res, json };
}

function slippageBps() {
  const pct = Number($('slippage').value);
  if (!Number.isFinite(pct) || pct < 0 || pct > 50) {
    throw new Error('slippage must be 0-50 (%)');
  }
  return Math.round(pct * 100);
}

async function connect() {
  const accounts = await rpc('eth_requestAccounts', []);
  if (!accounts[0]) throw new Error('wallet returned no account');
  const chainId = Number(await rpc('eth_chainId', []));
  if (chainId !== CONFIG.chainId) {
    await rpc('wallet_switchEthereumChain', [
      { chainId: '0x' + CONFIG.chainId.toString(16) },
    ]);
  }
  // Record the account only once the wallet is on the right chain;
  // a rejected switch must not leave a usable-looking session.
  account = accounts[0];
  $('account').textContent = account;
  log(`connected ${account} on chain ${CONFIG.chainId} (${CONFIG.chainName})`);
}

async function quoteBuy() {
  requireAccount();
  const bnbIn = parseUnits($('buyBnb').value);
  const q = decodeQuoteBuy(await call(CONFIG.demoCurve, encodeQuoteBuy(bnbIn)));
  $('buyQuote').textContent =
    `net out ${formatUnits(q.netOut)} PQT` +
    (q.refund > 0n ? `, refund ${formatUnits(q.refund)} BNB (graduation)` : '');
  return { bnbIn, q };
}

async function buy() {
  const { bnbIn, q } = await quoteBuy(); // fresh quote, never stale UI
  const minNetOut = applySlippageBps(q.netOut, slippageBps());
  await send(CONFIG.demoCurve, encodeBuy(minNetOut), bnbIn);
}

async function quoteSell() {
  requireAccount();
  const grossIn = parseUnits($('sellAmt').value);
  const q = decodeQuoteSell(
    await call(CONFIG.demoCurve, encodeQuoteSell(grossIn)),
  );
  $('sellQuote').textContent = `BNB out ${formatUnits(q.bnbOut)}`;
  return { grossIn, q };
}

async function sell() {
  const { grossIn, q } = await quoteSell();
  const allowance = decodeUint256(
    await call(CONFIG.demoToken, encodeAllowance(account, CONFIG.demoCurve)),
  );
  if (allowance < grossIn) {
    await send(CONFIG.demoToken, encodeApprove(CONFIG.demoCurve, grossIn));
    log('approve sent; wait for it to mine, then sell again');
    return;
  }
  const minBnbOut = applySlippageBps(q.bnbOut, slippageBps());
  await send(CONFIG.demoCurve, encodeSell(grossIn, minBnbOut));
}

// Issued permit cache: a permit is rate-limited (1 live per address,
// 3/day), so a retry after a wallet rejection or a failed send must
// reuse the same permit instead of applying for a new one (which the
// API would refuse while this one is live). Keyed by the exact
// request body; dropped once expired.
let issuedPermitCache = null; // { key, issued }

async function launch() {
  requireAccount();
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
  const nowSeconds = Math.floor(Date.now() / 1000);
  let issued =
    issuedPermitCache?.key === cacheKey &&
    issuedPermitCache.issued.permit.expiry > BigInt(nowSeconds)
      ? issuedPermitCache.issued
      : null;
  // Fetch + verify the authority pk BEFORE applying for a permit:
  // if the pk endpoint is down, no rate-limited permit slot is burned.
  const pkFetch = await fetchJson(`${CONFIG.permitApiBase}/authority-pk`);
  if (!pkFetch.res.ok) {
    throw new Error(`authority-pk fetch failed: HTTP ${pkFetch.res.status}`);
  }
  // Verified against the pinned hash, never the response's own claim.
  const authorityPk = decodeAuthorityPkResponse(
    pkFetch.json,
    CONFIG.authorityPkHash,
  );
  if (issued) {
    log(`reusing previously issued permit (log seq ${issued.logSeq})`);
  } else {
    const { res, json } = await fetchJson(`${CONFIG.permitApiBase}/permits`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: cacheKey,
    });
    if (!res.ok) {
      throw new Error(`permit refused: ${json?.error ?? `HTTP ${res.status}`}`);
    }
    // The API must not substitute params: validate the response
    // against exactly what the user typed before signing anything.
    issued = decodePermitIssueResponse(json, body, nowSeconds);
    issuedPermitCache = { key: cacheKey, issued };
    log(`permit issued, log seq ${issued.logSeq}`);
  }
  const data = encodeLaunch({
    authorityPk,
    params: issued.params,
    permit: issued.permit,
    signature: issued.signature,
  });
  await send(CONFIG.launchpad, data);
}

let takeoverProposal = null; // { id, ...decodeTakeoverProposal }

async function takeoverPropose() {
  requireAccount();
  const token = $('takeoverToken').value.trim();
  const beneficiary = $('takeoverBeneficiary').value.trim();
  await send(CONFIG.revenueTakeover, encodeTakeoverPropose(token, beneficiary));
  log('takeover proposal sent; load latest after it mines to get its id');
}

async function takeoverLoad() {
  requireAccount();
  const typed = $('takeoverId').value.trim();
  let id;
  if (typed) {
    if (!/^[0-9]+$/.test(typed)) throw new Error('proposal id must be a number');
    id = BigInt(typed);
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
  takeoverProposal = { id, ...proposal };
  const bar = takeoverBarMet(proposal.forVotes, proposal.againstVotes, needed);
  $('takeoverInfo').textContent =
    `#${id} ${status} — token ${proposal.token}, beneficiary ` +
    `${proposal.beneficiary}, FOR ${formatUnits(proposal.forVotes)} / ` +
    `needed ${formatUnits(needed)} (35% of supply), AGAINST ` +
    `${formatUnits(proposal.againstVotes)}, bar ${bar ? 'met' : 'not met'}, ` +
    `voting ends ${new Date(Number(proposal.votingEnd) * 1000).toISOString()}, ` +
    `your lock ${formatUnits(locked)} (${side})`;
  return takeoverProposal;
}

async function takeoverVote(support) {
  const proposal = await takeoverLoad(); // fresh state + recorded side
  const amount = parseUnits($('takeoverAmount').value);
  if (amount <= 0n) throw new Error('vote amount must be positive');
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
    await send(
      proposal.token,
      encodeApprove(CONFIG.revenueTakeover, amount),
    );
    log('approve sent; wait for it to mine, then vote again');
    return;
  }
  await send(
    CONFIG.revenueTakeover,
    encodeTakeoverVote(proposal.id, support, amount),
  );
}

async function takeoverWithdraw() {
  const proposal = await takeoverLoad();
  await send(CONFIG.revenueTakeover, encodeTakeoverWithdraw(proposal.id));
}

async function takeoverExecute() {
  const proposal = await takeoverLoad();
  const passed = decodeBool(
    await call(CONFIG.revenueTakeover, encodeTakeoverPassed(proposal.id)),
  );
  if (!passed) throw new Error('proposal has not passed the 35% + 2/3 bar');
  await send(CONFIG.revenueTakeover, encodeTakeoverExecute(proposal.id));
}

async function loadTokens() {
  if (!CONFIG.permitApiBase) {
    throw new Error('permit API not hosted yet (config.permitApiBase empty)');
  }
  const { res, json } = await fetchJson(`${CONFIG.permitApiBase}/tokens`);
  if (!res.ok) throw new Error(`token list unavailable (HTTP ${res.status})`);
  const tokens = decodeTokenListResponse(json, {
    chainId: CONFIG.chainId,
    permitAddress: CONFIG.launchPermit,
  });
  const list = $('tokenList');
  list.replaceChildren();
  // Name/symbol are attacker-controlled: textContent only, never HTML.
  for (const t of tokens) {
    const li = document.createElement('li');
    li.textContent = `${t.name} (${t.symbol}) — ${t.token} — block ${t.blockNumber}`;
    const use = document.createElement('button');
    use.textContent = 'Use for takeover';
    use.addEventListener('click', () => {
      $('takeoverToken').value = t.token;
    });
    li.append(' ', use);
    list.append(li);
  }
  $('tokenListNote').textContent =
    tokens.length === 0 ? 'No tokens launched yet.' : `${tokens.length} token(s) launched.`;
}

for (const [id, fn] of [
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
]) {
  // Disable while in flight: a double-click must not send two buys /
  // votes / launches (each is a real wallet transaction).
  $(id).addEventListener('click', async () => {
    const btn = $(id);
    if (btn.disabled) return;
    btn.disabled = true;
    try {
      await fn();
    } catch (e) {
      fail(e.message);
    } finally {
      btn.disabled = false;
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
