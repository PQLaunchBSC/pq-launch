// Token name/symbol screening for open permit issuance (item 2).
//
// CC's decided issuance model is open application + rate limits, so this
// screen is the only pre-signing check on what a token calls itself. It is
// deliberately narrow and deterministic (no ML, no trademark opinion):
//
//   1. Reserved identities: exact matches (after skeleton normalization)
//      against the platform's own names and major infrastructure/stablecoin
//      identities a launch here could plausibly impersonate.
//   2. Brand containment: a protected brand skeleton appearing inside the
//      token *name* skeleton (e.g. "Binance Official Coin"). Symbols are
//      only checked for exact reserved matches, because short symbols
//      collide innocently as substrings.
//   3. Duplicate identity: the same normalized (name, symbol) pair as an
//      already-launched token on this platform. Same name alone or same
//      symbol alone is allowed — meme tickers repeat everywhere; the pair
//      is what makes a copycat indistinguishable in listings.
//
// Skeleton normalization folds the cheap impersonation tricks: case,
// accents (NFKD + combining-mark strip), spacing/punctuation, and common
// leetspeak substitutions (0->o, 1->i, 3->e, 4->a, 5->s, 7->t, @->a,
// $->s). It does not fold Cyrillic/Greek homoglyphs; the request validator
// already rejects invisible/bidi characters, and a homoglyph table is a
// follow-up if abuse shows up. Screening is a floor, not a guarantee:
// passing means "not obviously impersonating", nothing more.
//
// Pure functions, no imports, no key material. The API layer supplies the
// launched-token index (from Launchpad events) and may extend the lists.

export const RESERVED_SKELETONS = Object.freeze([
  // Platform's own identity.
  'pqlaunch',
  'pqlaunchbsc',
  // Chain / venue infrastructure a BSC launch could impersonate.
  'binance',
  'bnbchain',
  'pancakeswap',
  'pancake',
  // Major assets / stablecoins (exact name or symbol).
  'bitcoin',
  'ethereum',
  'tether',
  'usdcoin',
  'btc',
  'eth',
  'bnb',
  'usdt',
  'usdc',
  'busd',
  'wbnb',
  'cake',
]);

// Brands blocked as a substring of the name skeleton. Kept shorter than
// the reserved list: generic words like "pancake" or "cake" are fine
// inside a longer meme name, "binance" is not.
export const PROTECTED_BRAND_SKELETONS = Object.freeze([
  'pqlaunch',
  'binance',
  'bnbchain',
  'pancakeswap',
  'tether',
]);

const LEET = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', '@': 'a', $: 's' };

/// Fold a name/symbol to its comparison skeleton: NFKD, strip combining
/// marks, lowercase, leetspeak-fold, drop everything non-alphanumeric.
export function skeleton(value) {
  if (typeof value !== 'string') return '';
  return value
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/gu, '')
    .toLowerCase()
    .replace(/[013457@$]/g, (c) => LEET[c])
    .replace(/[^a-z0-9]/g, '');
}

/// Screen one (name, symbol) pair. `launched` is an array of
/// { name, symbol } already launched on this platform. `extraReserved` /
/// `extraBrands` let operations extend the lists without a code change.
/// Returns { ok, reasons } with machine-readable reason codes; never
/// throws on bad input (empty skeletons are the validator's job, but a
/// name that skeletons to nothing is rejected here too, fail-closed).
export function screenTokenName(name, symbol, options = {}) {
  const { launched = [], extraReserved = [], extraBrands = [] } = options;
  const reasons = [];
  const nameSkel = skeleton(name);
  const symbolSkel = skeleton(symbol);

  if (nameSkel === '' || symbolSkel === '') {
    reasons.push('empty_skeleton');
    return Object.freeze({ ok: false, reasons: Object.freeze(reasons) });
  }

  const reserved = new Set([...RESERVED_SKELETONS, ...extraReserved.map(skeleton)]);
  if (reserved.has(nameSkel)) reasons.push('reserved_name');
  if (reserved.has(symbolSkel)) reasons.push('reserved_symbol');

  const brands = [...PROTECTED_BRAND_SKELETONS, ...extraBrands.map(skeleton)].filter(Boolean);
  if (brands.some((b) => nameSkel.includes(b))) reasons.push('protected_brand_in_name');

  for (const prior of launched) {
    if (!prior) continue;
    if (skeleton(prior.name) === nameSkel && skeleton(prior.symbol) === symbolSkel) {
      reasons.push('duplicate_name_symbol');
      break;
    }
  }

  return Object.freeze({ ok: reasons.length === 0, reasons: Object.freeze(reasons) });
}
