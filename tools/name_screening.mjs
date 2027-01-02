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
// 9->q, @->a, $->s, !/|->i), Cyrillic/Greek homoglyphs (pass 10: "Bin\u0430nce"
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
  // Pass 53: wrapped-asset tickers on BSC; wbnb was reserved but
  // its BTC/ETH siblings were not, so symbol WBTC/WETH passed.
  'wbtc',
  'weth',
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
  // Pass 53: 9 is the q lookalike ("P9Launch" passed the
  // pqlaunch brand containment); 2/6 have no single reading.
  9: 'q',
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
  // Pass 34: the rest of lowercase Greek (only half the alphabet was
  // folded, so "βitcoin", "ηinance", "bitcσin", "binanςe" passed),
  // IPA twins of folded Greek (ɛ/ʊ/ʋ for ε/υ/ν), hooked/stroked
  // Latin variants, and currency/math signs that are symbols (not
  // letters) and so were dropped entirely like ₿/₮ in pass 27:
  // "€thereum" skeletoned to "thereum", "binan¢e" to "binane",
  // "∑thereum" to "thereum". µ (micro sign) NFKD-folds to μ first.
  '\u03b2': 'b', '\u03b3': 'y', '\u03b4': 'd', '\u03b6': 'z',
  '\u03b7': 'n', '\u03b8': 'o', '\u03bb': 'l', '\u03bc': 'u',
  '\u03c0': 'n', '\u03c3': 'o', '\u03c2': 'c', '\u03c6': 'o',
  '\u03c8': 'y',
  '\u025b': 'e', '\u0254': 'c', '\u0259': 'e', '\u028a': 'u',
  '\u028b': 'v', '\u0275': 'o', '\u0283': 's', '\u014b': 'n',
  '\u0271': 'm', '\u027e': 'r', '\u0282': 's', '\u0288': 't',
  '\u0289': 'u', '\u028e': 'y', '\u028d': 'm', '\u0265': 'h',
  '\u0268': 'i', '\u0180': 'b', '\u0253': 'b', '\u0192': 'f',
  '\u0199': 'k', '\u01bf': 'p', '\u00fe': 'p', '\u026f': 'm',
  '\u0272': 'n', '\u0273': 'n', '\u026d': 'l',
  '\u0292': 'z', '\u0290': 'z', '\u01b4': 'y', '\u01b6': 'z',
  '\u0188': 'c', '\u0256': 'd', '\u0257': 'd', '\u018c': 'd',
  '\u0260': 'g', '\u0263': 'y', '\u01a1': 'o', '\u01b0': 'u',
  '\u019b': 'l', '\u01a5': 'p', '\u01a8': 's',
  '\u0250': 'a', '\u0255': 'c', '\u0258': 'e', '\u025a': 'e',
  '\u025c': 'e', '\u025f': 'j', '\u0264': 'y', '\u0266': 'h',
  '\u0270': 'm', '\u0276': 'oe', '\u0277': 'w', '\u0278': 'o',
  '\u0279': 'r', '\u028c': 'v', '\u0267': 'h', '\u026c': 'l',
  '\u20ac': 'e', '\u00a2': 'c', '\u00a3': 'l', '\u00a5': 'y',
  '\u20bd': 'p', '\u20b9': 'r', '\u20a6': 'n', '\u20b1': 'p',
  '\u20b5': 'c', '\u20b8': 't', '\u20ba': 't', '\u20ad': 'k',
  '\u20b2': 'g', '\u20a3': 'f', '\u20a9': 'w', '\u20a4': 'l',
  '\u2211': 'e', '\u2203': 'e', '\u222b': 's', '\u2202': 'd',
  '\u2200': 'a',
  // Pass 43: letterlike symbols dropped entirely like \u20bf/\u20ae in
  // pass 27 ("\u00a9ake" skeletoned to "ake" and passed the reserved
  // "cake"), the remaining IPA twins, Greek yot / stroked rho,
  // Cyrillic q/w lookalikes, Armenian o/u/h/m, Lisu B, Cherokee
  // letters that render as Latin capitals ("B\u13cfnance" passed;
  // keys are the lowercase forms toLowerCase produces), and
  // Arabic-Indic / Extended Arabic-Indic digits, which are numbers
  // (kept, not leet-folded) so "B\u0661nance" passed.
  '\u00a9': 'c', '\u00ae': 'r', '\u2117': 'p', '\u212e': 'e',
  '\u0284': 'f', '\u029b': 'g', '\u026e': 'l', '\u0285': 'l',
  '\u0286': 's', '\u0287': 't', '\u0291': 'z', '\u0293': 'z',
  '\u03f3': 'j', '\u03fc': 'p',
  '\u051b': 'q', '\u051d': 'w',
  '\u0585': 'o', '\u057d': 'u', '\u0570': 'h', '\u0574': 'm',
  '\ua4d0': 'b',
  '\uab70': 'd', '\uab71': 'r', '\uab72': 't', '\uab7a': 'a',
  '\uab7b': 'j', '\uab7c': 'e', '\uab83': 'w', '\uab86': 'g',
  '\uab87': 'm', '\uab89': 'h', '\uab91': 'z', '\uab9f': 'i',
  '\uaba4': 'w', '\uaba5': 's', '\uaba7': 'j', '\uaba9': 'v',
  '\uabaa': 's', '\uabab': 'p', '\uabad': 'l', '\uabaf': 'c',
  '\uabb3': 'g', '\uabb6': 'k', '\uabb9': 'g',
  '\u0660': 'o', '\u0661': 'i', '\u0662': '2', '\u0663': 'e',
  '\u0664': 'a', '\u0665': 's', '\u0666': '6', '\u0667': 't',
  '\u0668': 'b', '\u0669': 'q',
  '\u06f0': 'o', '\u06f1': 'i', '\u06f2': '2', '\u06f3': 'e',
  '\u06f4': 'a', '\u06f5': 's', '\u06f6': '6', '\u06f7': 't',
  '\u06f8': 'b', '\u06f9': 'q',
  // Pass 53: stroked t renders as t in a listing and NFKD does
  // not decompose it ("ŧether" passed the tether brand check).
  '\u0167': 't',
  // Pass 58: hooked/barred Latin letters that render as plain
  // ASCII in a listing and survive NFKD + lowercasing unfolded:
  // "Ƃinance"/"ƂNB"/"WƂTC" (Ƃ lowers to ƃ), "Binanȼe",
  // "Ȼake"/"USDȻ" (Ȼ lowers to ȼ), "BinancƎ" (Ǝ lowers to
  // ǝ), and "Ⱦether" (Ⱦ lowers to ⱦ) all passed. Keys are the
  // lowercase forms toLowerCase produces.
  '\u0183': 'b', '\u023c': 'c', '\u01dd': 'e', '\u2c66': 't',
  // Pass 58: the rest of the Lisu block. Fraser script is
  // built from Latin capitals, so most letters render as the
  // ASCII letter outright ("ꓑQLaunch", "PQꓡaunch",
  // "Biꓠance" passed; only ꓐ was folded, pass 43). Folded
  // here: every Lisu letter that clearly renders as a Latin
  // letter. Deliberately not folded: the rotated/mirrored
  // forms (ꓕ ⊥, ꓘ, ꓛ Ɔ, ꓞ, ꓤ, ꓨ, ꓭ, ꓯ ∀, ꓵ ∩, ꓶ, ꓷ)
  // and the tone letters (ꓸ-ꓽ, punctuation-shaped), which do
  // not read as a specific Latin letter. ꓥ (Λ-shaped) folds
  // to a, and ꓱ (Ǝ-shaped) to e, matching the ǝ fold above.
  // Note ꓠ renders as N, not Q — there is no Q-shaped Lisu
  // letter — so it folds to n.
  '\ua4d1': 'p', '\ua4d2': 'd', '\ua4d3': 'd', '\ua4d4': 't',
  '\ua4d6': 'g', '\ua4d7': 'k', '\ua4d9': 'j', '\ua4da': 'c',
  '\ua4dc': 'z', '\ua4dd': 'f', '\ua4df': 'm', '\ua4e0': 'n',
  '\ua4e1': 'l', '\ua4e2': 's', '\ua4e3': 'r', '\ua4e5': 'a',
  '\ua4e6': 'v', '\ua4e7': 'h', '\ua4ea': 'w', '\ua4eb': 'x',
  '\ua4ec': 'y', '\ua4ee': 'a', '\ua4f0': 'e', '\ua4f1': 'e',
  '\ua4f2': 'i', '\ua4f3': 'o', '\ua4f4': 'u',
  // Pass 58: Cherokee letters that clearly render as Latin
  // letters but were not folded in pass 43 (keys are the
  // lowercase forms; uppercase Cherokee lowers into the
  // AB70-ABBF block, and U+13F0-13F5 lower to U+13F8-13FD).
  // E.g. Ꮋ (H), Ꮓ (Z), Ꮥ already folded but Ꮤ/Ꮣ neighbours
  // were not, so "EtᎻer" / "Ꮓ" spellings passed. Ambiguous
  // shapes (curls, ligature-like forms) stay unfolded.
  '\uab73': 'd', '\uab75': 'i', '\uab77': 'o', '\uab79': 'y',
  '\uab7e': 'p', '\uab80': 'f', '\uab85': 'p', '\uab8b': 'h',
  '\uab8d': 'y', '\uab8e': 'o', '\uab8f': 't', '\uab90': 'g',
  '\uab92': 'h', '\uab93': 'z', '\uab94': 'q', '\uab95': 'o',
  '\uab96': 'i', '\uab97': 'w', '\uab9b': 'e', '\uab9c': 'u',
  '\uab9d': 's', '\uab9e': 'a', '\uaba0': 't', '\uaba2': 'r',
  '\uaba3': 'b', '\uaba6': 't', '\uabae': 'l', '\uabb0': 'u',
  '\uabb2': 'p', '\uabb4': 'v', '\uabb7': 'd', '\uabb8': 'c',
  '\uabba': 'w', '\uabbb': 'o', '\uabbd': 'q', '\uabbf': 'w',
  '\u13f8': 'b', '\u13fa': 'h', '\u13fb': 'g', '\u13fc': 'b',
  '\u13fd': 'g',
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
  'verified', 'real', 'original', 'the',
  // Pass 53: "Wrapped BTC" claims to be the wrapped asset, the
  // same impersonation shape as "Real BTC"; long brands were
  // already containment-blocked, short tickers were not.
  'wrapped',
]);

function isReservedSkeleton(skel, reserved) {
  // Affixes compose (pass 34): only one affix was stripped, so
  // "OfficialRealBTC", "BTCVerifiedOfficial", and "TheRealBTC"
  // passed while "OfficialBTC" was reserved. Strip affixes from
  // either end repeatedly; the seen set bounds the search to the
  // distinct remainders (a crafted "realrealreal…" name would
  // otherwise branch exponentially). Generic suffixes ("coin",
  // "token", "team", a year) still stay allowed for short tickers.
  const seen = new Set([skel]);
  const stack = [skel];
  while (stack.length > 0) {
    const current = stack.pop();
    if (reserved.has(current)) return true;
    for (const affix of IMPERSONATION_AFFIXES) {
      if (current.length <= affix.length) continue;
      if (current.startsWith(affix)) {
        const rest = current.slice(affix.length);
        if (!seen.has(rest)) { seen.add(rest); stack.push(rest); }
      }
      if (current.endsWith(affix)) {
        const rest = current.slice(0, -affix.length);
        if (!seen.has(rest)) { seen.add(rest); stack.push(rest); }
      }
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
  try {
    // Pass 43: only the array's frozenness was checked, so a frozen
    // array of mutable entries cached skeletons that went stale
    // when an entry was edited in place — duplicate detection
    // silently compared against the old pair. Cache only when
    // every entry is frozen too (the reader's index shape).
    const cacheable =
      Object.isFrozen(launched) &&
      launched.every((e) => e !== null && typeof e === 'object' && Object.isFrozen(e));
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
  } catch {
    // Throwing getter / Proxy entry (pass 43): malformed index,
    // fail closed instead of breaking the never-throws contract.
    return null;
  }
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
    // Emoji letter blocks (pass 34): negative-circled, negative-
    // squared, and regional-indicator letters are symbols, not
    // letters, so they were dropped entirely — "\u{1F171}inance"
    // skeletoned to "inance" and passed. (Plain squared/circled
    // letters already NFKD-fold.) Each block is 26 contiguous
    // code points starting at A.
    .replace(/[\u{1F150}-\u{1F169}\u{1F170}-\u{1F189}\u{1F1E6}-\u{1F1FF}]/gu, (c) => {
      const cp = c.codePointAt(0);
      const base = cp < 0x1f170 ? 0x1f150 : cp < 0x1f1e6 ? 0x1f170 : 0x1f1e6;
      return String.fromCharCode(0x61 + cp - base);
    })
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/gu, '')
    .toLowerCase()
    .replace(HOMOGLYPH_RE, (c) => HOMOGLYPHS[c])
    // ! and | fold to i only between letters ("B!nance"), so a trailing
    // exclamation ("PQ Launch!") still skeletons to the plain name.
    .replace(/(?<=[a-z])[!|](?=[a-z])/g, 'i')
    .replace(/[01345789@$]/g, (c) => LEET[c])
    .replace(/[^\p{L}\p{N}]/gu, '')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

const EMPTY_EXTRAS = Object.freeze([]);

// Skeletonized operator extras, cached by frozen-array identity
// (pass 34): every screen re-validated and re-skeletoned every
// extra (twice — once to validate, once to map), so a 2,000-entry
// reserved list cost ~6 ms of serialized issuance-queue time per
// unauthenticated POST. Only frozen arrays are cached (the API
// freezes private copies at startup), so identity cannot go stale
// under mutation; a mutable array is re-read every call, exactly
// like the launched-pair cache above. WeakMaps: the cache dies
// with the lists it describes.
const extrasCache = new WeakMap(); // extraReserved -> WeakMap<extraBrands, lists|null>

/// { reserved, brands } skeleton lists for the operator extras, or
/// null if either list is malformed (not an array, or an entry
/// without a non-empty skeleton).
function screeningLists(extraReserved, extraBrands) {
  try {
    return screeningListsInner(extraReserved, extraBrands);
  } catch {
    // Throwing getter / Proxy list (pass 43): malformed extras,
    // fail closed instead of breaking the never-throws contract.
    return null;
  }
}

function screeningListsInner(extraReserved, extraBrands) {
  const cacheable =
    Array.isArray(extraReserved) && Array.isArray(extraBrands) &&
    Object.isFrozen(extraReserved) && Object.isFrozen(extraBrands);
  if (cacheable) {
    const byBrands = extrasCache.get(extraReserved);
    if (byBrands && byBrands.has(extraBrands)) return byBrands.get(extraBrands);
  }
  const skeletonize = (list) => {
    if (!Array.isArray(list)) return null;
    const out = [];
    for (const v of list) {
      if (typeof v !== 'string') return null;
      const skel = skeleton(v);
      if (skel === '') return null;
      out.push(skel);
    }
    return out;
  };
  const reservedExtras = skeletonize(extraReserved);
  const brandExtras = skeletonize(extraBrands);
  const lists =
    reservedExtras === null || brandExtras === null
      ? null
      : {
          reserved: new Set([...RESERVED_SKELETONS, ...reservedExtras]),
          brands: [...PROTECTED_BRAND_SKELETONS, ...brandExtras].filter(Boolean),
        };
  if (cacheable) {
    let byBrands = extrasCache.get(extraReserved);
    if (!byBrands) {
      byBrands = new WeakMap();
      extrasCache.set(extraReserved, byBrands);
    }
    byBrands.set(extraBrands, lists);
  }
  return lists;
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
  // Unknown option keys are the same silent drop (pass 34): a typo'd
  // `extraReservedd` screened with no extras at all and passed.
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    return Object.freeze({ ok: false, reasons: Object.freeze(['invalid_screening_options']) });
  }
  let launched, extraReserved, extraBrands;
  try {
    for (const key of Object.keys(options)) {
      if (key !== 'launched' && key !== 'extraReserved' && key !== 'extraBrands') {
        return Object.freeze({ ok: false, reasons: Object.freeze(['invalid_screening_options']) });
      }
    }
    // Pass 43: a throwing getter / Proxy options object escaped as
    // a raw exception, breaking the never-throws contract above.
    ({ launched = [], extraReserved = EMPTY_EXTRAS, extraBrands = EMPTY_EXTRAS } = options);
  } catch {
    return Object.freeze({ ok: false, reasons: Object.freeze(['invalid_screening_options']) });
  }
  const lists = screeningLists(extraReserved, extraBrands);
  if (lists === null) {
    return Object.freeze({ ok: false, reasons: Object.freeze(['invalid_screening_options']) });
  }
  const { reserved, brands } = lists;
  if (isReservedSkeleton(nameSkel, reserved)) reasons.push('reserved_name');
  if (isReservedSkeleton(symbolSkel, reserved)) reasons.push('reserved_symbol');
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
