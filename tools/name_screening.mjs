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
//      token name *or symbol* skeleton (e.g. "Binance Official Coin", or
//      symbol "BINANCEOFFICIAL"). Brand skeletons are long (>= 6 chars),
//      so containment cannot collide innocently the way a short ticker
//      substring could.
//   3. Duplicate identity: the same normalized (name, symbol) pair as an
//      already-launched token on this platform. Same name alone or same
//      symbol alone is allowed — meme tickers repeat everywhere; the pair
//      is what makes a copycat indistinguishable in listings.
//
// Skeleton normalization folds the cheap impersonation tricks: case,
// accents (NFKD + combining-mark strip), spacing/punctuation, common
// leetspeak substitutions (0->o, 1->i, 3->e, 4->a, 5->s, 7->t, 8->b,
// @->a, $->s, !/|->i), Cyrillic/Greek homoglyphs (pass 10: "Bin\u0430nce"
// with a Cyrillic a previously skeletoned to "binnce" and passed), and
// the visual digraphs rn->m / vv->w. Non-Latin letters that are not
// homoglyphs are kept, so a Chinese name skeletons to itself instead of
// to nothing (duplicate detection works; it is not rejected as empty).
// Screening is a floor, not a guarantee: passing means "not obviously
// impersonating", nothing more.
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
  // Pass 10: "Bitcoin Official" / "Ethereum Official" previously passed
  // because only the exact names were reserved.
  'bitcoin',
  'ethereum',
  'usdcoin',
]);

const LEET = {
  0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', 8: 'b',
  '@': 'a', $: 's', '!': 'i', '|': 'i',
};

// Cyrillic / Greek / Latin lookalikes that render as ASCII letters.
// Applied after lowercasing, so only lowercase forms are listed.
const HOMOGLYPHS = {
  // Cyrillic: a e o p c y x i j s h d (and Ukrainian/Russian variants)
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
  '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
  '\u0458': 'j', '\u0455': 's', '\u04bb': 'h', '\u0501': 'd',
  '\u043a': 'k', '\u043c': 'm', '\u043d': 'h', '\u0442': 't',
  '\u0432': 'b',
  // Greek: alpha epsilon iota kappa nu omicron rho tau upsilon chi omega
  '\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i', '\u03ba': 'k',
  '\u03bd': 'v', '\u03bf': 'o', '\u03c1': 'p', '\u03c4': 't',
  '\u03c5': 'u', '\u03c7': 'x', '\u03c9': 'w',
  // Latin lookalikes NFKD does not decompose.
  '\u0131': 'i', '\u2113': 'l', '\u00f8': 'o', '\u0111': 'd',
  '\u00df': 'ss', '\u00e6': 'ae', '\u0153': 'oe',
};
const HOMOGLYPH_RE = new RegExp('[' + Object.keys(HOMOGLYPHS).join('') + ']', 'gu');

/// Fold a name/symbol to its comparison skeleton: NFKD, strip combining
/// marks, lowercase, homoglyph/leet-fold, drop spacing/punctuation,
/// fold visual digraphs (rn->m, vv->w). Non-Latin letters survive.
export function skeleton(value) {
  if (typeof value !== 'string') return '';
  return value
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/gu, '')
    .toLowerCase()
    .replace(HOMOGLYPH_RE, (c) => HOMOGLYPHS[c])
    // ! and | fold to i only between letters ("B!nance"), so a trailing
    // exclamation ("PQ Launch!") still skeletons to the plain name.
    .replace(/(?<=[a-z])[!|](?=[a-z])/g, 'i')
    .replace(/[0134578@$]/g, (c) => LEET[c])
    .replace(/[^\p{L}\p{N}]/gu, '')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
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
  if (brands.some((b) => symbolSkel.includes(b))) reasons.push('protected_brand_in_symbol');

  for (const prior of launched) {
    if (!prior) continue;
    if (skeleton(prior.name) === nameSkel && skeleton(prior.symbol) === symbolSkel) {
      reasons.push('duplicate_name_symbol');
      break;
    }
  }

  return Object.freeze({ ok: reasons.length === 0, reasons: Object.freeze(reasons) });
}
