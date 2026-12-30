// Token name/symbol screening for open permit issuance (item 2).
//
// CC's decided issuance model is open application + rate limits, so this
// screen is the only pre-signing check on what a token calls itself. It is
// deliberately narrow and deterministic (no ML, no trademark opinion):
//
//   1. Reserved identities: exact matches (after skeleton normalization)
//      against the platform's own names and major infrastructure/stablecoin
//      identities a launch here could plausibly impersonate, plus
//      impersonation-affix variants of a reserved identity ("BTC
//      Official", "Official ETH", "Real USDT" — pass 19: the long brand
//      names were containment-blocked, but the short tickers were only
//      exact-reserved, so ticker + "Official" passed).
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
// the visual digraphs rn->m / vv->w, and Latin small-capital letters
// (pass 19: "\u0299\u026a\u0274\u1d00\u0274\u1d04\u1d07" renders as BINANCE but
// NFKD does not fold it). Non-Latin letters that are not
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
  // Pass 27: IPA / hooked letters that render as plain ASCII in a
  // listing ("Bin\u0251nce", "PQL\u0251unch", "\u01adether" all passed),
  // plus the crypto signs, which are symbols (not letters) and so
  // were dropped entirely: "\u20bfitcoin" skeletoned to "itcoin",
  // "USD\u20ae" to "usd", "\u039eTH" to a non-Latin xi + "th".
  '\u0251': 'a', '\u0261': 'g', '\u0269': 'i', '\u01ad': 't',
  '\u0142': 'l', '\u00f0': 'd', '\u03be': 'e',
  '\u20bf': 'b', '\u20ae': 't',
  // Latin small capitals (pass 19): stylistic Latin, not a distinct
  // script; folding only affects reserved/duplicate comparisons.
  '\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd',
  '\u1d07': 'e', '\ua730': 'f', '\u0262': 'g', '\u029c': 'h',
  '\u026a': 'i', '\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l',
  '\u1d0d': 'm', '\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p',
  '\u01eb': 'q', '\u0280': 'r', '\ua731': 's', '\u1d1b': 't',
  '\u1d1c': 'u', '\u1d20': 'v', '\u1d21': 'w', '\u028f': 'y',
  '\u1d22': 'z',
};

// Affixes that turn a reserved identity into an impersonation claim
// when glued to either side of its skeleton (pass 19). Deliberately
// short: generic suffixes ("coin", "token", "party") stay allowed for
// the short tickers, and long brands are containment-blocked anyway.
const IMPERSONATION_AFFIXES = Object.freeze([
  'official', 'officialcoin', 'officialtoken', 'theofficial',
  'verified', 'real', 'original',
]);

function isReservedSkeleton(skel, reserved) {
  if (reserved.has(skel)) return true;
  for (const r of reserved) {
    if (!r || r === skel) continue;
    for (const affix of IMPERSONATION_AFFIXES) {
      if (skel === r + affix || skel === affix + r) return true;
    }
  }
  return false;
}

// Launched-pair skeleton cache keyed by index identity (pass 19):
// screening re-skeletoned every launched name/symbol (NFKD + folds)
// on every POST — ~33 ms per request against a 20k index in
// reproduction, unauthenticated work that grows with launches, the
// same amplifier pass 18 removed from getLaunched itself. Only
// frozen arrays are cached (the reader's index is frozen, entries
// included), so identity cannot go stale under mutation; a mutable
// array is re-read every call. WeakMap: the cache dies with the
// index it describes.
const launchedPairCache = new WeakMap();

/// Set of "nameSkel\0symbolSkel" pairs for the launched index, or
/// null if the index is malformed (not an array, or an entry without
/// string name/symbol). A malformed entry used to skeleton to '' and
/// be silently skipped, so a wiring bug that dropped names from the
/// index disabled duplicate detection instead of failing closed.
function launchedPairs(launched) {
  if (!Array.isArray(launched)) return null;
  const cacheable = Object.isFrozen(launched);
  if (cacheable && launchedPairCache.has(launched)) {
    return launchedPairCache.get(launched);
  }
  let pairs = new Set();
  for (const prior of launched) {
    if (
      prior === null || typeof prior !== 'object' ||
      typeof prior.name !== 'string' || typeof prior.symbol !== 'string'
    ) {
      pairs = null;
      break;
    }
    pairs.add(skeleton(prior.name) + '\u0000' + skeleton(prior.symbol));
  }
  if (cacheable) launchedPairCache.set(launched, pairs);
  return pairs;
}
const HOMOGLYPH_RE = new RegExp('[' + Object.keys(HOMOGLYPHS).join('') + ']', 'gu');

/// Fold a name/symbol to its comparison skeleton: NFKD, strip combining
/// marks, lowercase, homoglyph/leet-fold, drop spacing/punctuation,
/// fold visual digraphs (rn->m, vv->w). Non-Latin letters survive.
export function skeleton(value) {
  if (typeof value !== 'string') return '';
  return value
    // Small-capital q substitute (pass 19): NFKD decomposes U+01EB
    // to o + combining ogonek before the homoglyph fold can see it,
    // so fold it to q first. Skeleton-only; rendering is untouched.
    .replace(/[\u01ea\u01eb]/g, 'q')
    // Greek beta symbol (pass 27): NFKD decomposes U+03D0 to beta
    // before the homoglyph fold, so fold it to b first, like q above.
    .replace(/\u03d0/g, 'b')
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
  const reasons = [];
  const nameSkel = skeleton(name);
  const symbolSkel = skeleton(symbol);

  if (nameSkel === '' || symbolSkel === '') {
    reasons.push('empty_skeleton');
    return Object.freeze({ ok: false, reasons: Object.freeze(reasons) });
  }

  // Pass 27: "never throws" was false for malformed options — null
  // options and a string extraReserved threw TypeError out of the
  // screen (a 500 in the API layer, not a screening verdict), and a
  // non-string extra entry skeletoned to '' and was silently dropped,
  // so an operator's intended reservation vanished. Fail closed.
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    return Object.freeze({ ok: false, reasons: Object.freeze(['invalid_screening_options']) });
  }
  const { launched = [], extraReserved = [], extraBrands = [] } = options;
  const validExtras = (list) =>
    Array.isArray(list) && list.every((v) => typeof v === 'string' && skeleton(v) !== '');
  if (!validExtras(extraReserved) || !validExtras(extraBrands)) {
    return Object.freeze({ ok: false, reasons: Object.freeze(['invalid_screening_options']) });
  }

  const reserved = new Set([...RESERVED_SKELETONS, ...extraReserved.map(skeleton)]);
  if (isReservedSkeleton(nameSkel, reserved)) reasons.push('reserved_name');
  if (isReservedSkeleton(symbolSkel, reserved)) reasons.push('reserved_symbol');

  const brands = [...PROTECTED_BRAND_SKELETONS, ...extraBrands.map(skeleton)].filter(Boolean);
  if (brands.some((b) => nameSkel.includes(b))) reasons.push('protected_brand_in_name');
  if (brands.some((b) => symbolSkel.includes(b))) reasons.push('protected_brand_in_symbol');

  const pairs = launchedPairs(launched);
  if (pairs === null) {
    reasons.push('invalid_launched_index');
  } else if (pairs.has(nameSkel + '\u0000' + symbolSkel)) {
    reasons.push('duplicate_name_symbol');
  }

  return Object.freeze({ ok: reasons.length === 0, reasons: Object.freeze(reasons) });
}
