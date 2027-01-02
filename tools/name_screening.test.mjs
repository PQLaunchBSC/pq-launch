// Tests for tools/name_screening.mjs. Run: node --test tools/name_screening.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { skeleton, screenTokenName } from './name_screening.mjs';

test('skeleton folds case, spacing, punctuation, accents, leetspeak', () => {
  assert.equal(skeleton('PQ Launch!'), 'pqlaunch');
  assert.equal(skeleton('Bïnance'), 'binance');
  assert.equal(skeleton('T3TH3R'), 'tether');
  assert.equal(skeleton('U$D7'), 'usdt');
  assert.equal(skeleton('Quantum Cat'), 'quantumcat');
  assert.equal(skeleton(42), '');
});

test('ordinary meme names pass', () => {
  assert.deepEqual(screenTokenName('Quantum Cat', 'QCAT'), { ok: true, reasons: [] });
  // Generic words inside a longer name are fine.
  assert.equal(screenTokenName('Pancake Cat', 'PCAT').ok, true);
  assert.equal(screenTokenName('Cake Moon', 'CMOON').ok, true);
});

test('reserved exact name/symbol rejected, incl. folded variants', () => {
  assert.ok(screenTokenName('PQLaunch', 'PQL').reasons.includes('reserved_name'));
  assert.ok(screenTokenName('PQ Launch BSC', 'PQL').reasons.includes('reserved_name'));
  assert.ok(screenTokenName('Totally Legit Dollar', 'USDT').reasons.includes('reserved_symbol'));
  assert.ok(screenTokenName('Totally Legit Dollar', 'u$dt').reasons.includes('reserved_symbol'));
  assert.ok(screenTokenName('Binance', 'BNX').reasons.includes('reserved_name'));
});

test('protected brand inside name or symbol rejected', () => {
  const r = screenTokenName('Binance Official Coin', 'BOC');
  assert.equal(r.ok, false);
  assert.ok(r.reasons.includes('protected_brand_in_name'));
  assert.ok(screenTokenName('B1nance Rewards', 'BRW').reasons.includes('protected_brand_in_name'));
  // Pass 10: brand skeletons are long, so containment in the symbol is
  // deliberate impersonation, not an innocent ticker collision.
  assert.ok(
    screenTokenName('Quantum Cat', 'BINANCEOFF').reasons.includes('protected_brand_in_symbol'),
  );
  assert.ok(
    screenTokenName('Quantum Cat', 'PQLAUNCHX').reasons.includes('protected_brand_in_symbol'),
  );
});

test('homoglyph / leet / digraph impersonation rejected; CJK names pass', () => {
  // Cyrillic a / i inside an otherwise ASCII brand.
  assert.ok(screenTokenName('Bin\u0430nce', 'BNX').reasons.includes('reserved_name'));
  assert.ok(screenTokenName('B\u0456nance', 'BNX').reasons.includes('reserved_name'));
  assert.ok(screenTokenName('B!nance', 'BNX').reasons.includes('reserved_name'));
  assert.ok(screenTokenName('8itcoin', '8TC').reasons.includes('reserved_name'));
  assert.ok(screenTokenName('Bitcoin Official', 'BTCO').reasons.includes('protected_brand_in_name'));
  assert.ok(screenTokenName('Ethereum Official', 'ETHO').reasons.includes('protected_brand_in_name'));
  assert.ok(screenTokenName('Pancakesvvap', 'PC').reasons.includes('reserved_name'));
  // rn->m digraph cannot dodge the duplicate pair check.
  const launched = [{ name: 'Quantum Cat', symbol: 'QCAT' }];
  assert.ok(
    screenTokenName('Quanturn Cat', 'QCAT', { launched }).reasons.includes('duplicate_name_symbol'),
  );
  // Non-Latin names skeleton to themselves, not to empty.
  assert.equal(skeleton('\u91cf\u5b50\u732b'), '\u91cf\u5b50\u732b');
  assert.equal(screenTokenName('\u91cf\u5b50\u732b', 'QCAT').ok, true);
  assert.ok(
    screenTokenName('\u91cf\u5b50\u732b', 'QCAT', {
      launched: [{ name: '\u91cf\u5b50\u732b', symbol: 'QCAT' }],
    }).reasons.includes('duplicate_name_symbol'),
  );
});

test('duplicate (name, symbol) pair rejected; either alone allowed', () => {
  const launched = [{ name: 'Quantum Cat', symbol: 'QCAT' }];
  assert.ok(
    screenTokenName('quantum-cat', 'qcat', { launched }).reasons.includes('duplicate_name_symbol'),
  );
  assert.equal(screenTokenName('Quantum Cat', 'QCAT2', { launched }).ok, true);
  assert.equal(screenTokenName('Quantum Dog', 'QCAT', { launched }).ok, true);
});

test('empty skeleton fails closed; extra lists extend screening', () => {
  assert.deepEqual(screenTokenName('---', 'QCAT').reasons, ['empty_skeleton']);
  assert.equal(screenTokenName('Quantum Cat', null).ok, false);
  const r = screenTokenName('Flap Clone', 'FLAPC', { extraBrands: ['Flap'] });
  assert.ok(r.reasons.includes('protected_brand_in_name'));
  assert.ok(
    screenTokenName('Moon', 'MOON', { extraReserved: ['moon'] }).reasons.includes('reserved_symbol'),
  );
});

test('pass 19: ticker + impersonation affix and small capitals rejected', () => {
  // Short tickers were only exact-reserved; "BTC Official" passed
  // while "Bitcoin Official" was brand-blocked.
  for (const name of ['BTC Official', 'Official ETH', 'USDT Verified', 'Real BNB', 'Cake Original']) {
    assert.ok(screenTokenName(name, 'XYZ').reasons.includes('reserved_name'), name);
  }
  assert.ok(screenTokenName('Quantum Cat', 'BTCOFFICIAL').reasons.includes('reserved_symbol'));
  // Generic suffixes stay allowed; affix alone is fine.
  assert.equal(screenTokenName('BTC Party', 'BTCP').ok, true);
  assert.equal(screenTokenName('Official Cat', 'OCAT').ok, true);
  assert.equal(screenTokenName('Cake Moon', 'CMOON').ok, true);
  // Latin small capitals render as the brand but NFKD does not fold.
  assert.equal(skeleton('\u0299\u026a\u0274\u1d00\u0274\u1d04\u1d07'), 'binance');
  assert.ok(
    screenTokenName('\u1d18\u01eb\u029f\u1d00\u1d1c\u0274\u1d04\u029c', 'PQL').reasons.includes('reserved_name'),
  );
  // Small-capital copycat of a launched pair is a duplicate.
  const launched = [{ name: 'Quantum Cat', symbol: 'QCAT' }];
  assert.ok(
    screenTokenName('\u01eb\u1d1c\u1d00\u0274\u1d1b\u1d1c\u1d0d \u1d04\u1d00\u1d1b', 'QCAT', { launched })
      .reasons.includes('duplicate_name_symbol'),
  );
});

test('pass 19: malformed launched index fails closed; frozen index skeletons cached', () => {
  assert.ok(
    screenTokenName('Quantum Cat', 'QCAT', { launched: [{ name: null, symbol: 'QCAT' }] })
      .reasons.includes('invalid_launched_index'),
  );
  assert.ok(
    screenTokenName('Quantum Cat', 'QCAT', { launched: [null] })
      .reasons.includes('invalid_launched_index'),
  );
  assert.ok(
    screenTokenName('Quantum Cat', 'QCAT', { launched: 'nope' })
      .reasons.includes('invalid_launched_index'),
  );
  // Frozen index (the reader's shape): second screen must not
  // re-read/re-skeleton entries. Getter counts prove the cache.
  let reads = 0;
  const prior = {
    get name() { reads += 1; return 'Quantum Cat'; },
    get symbol() { reads += 1; return 'QCAT'; },
  };
  // Pass 43: cache requires frozen entries too, not just a frozen
  // array (mutable entries went stale in the pair cache).
  const launched = Object.freeze([Object.freeze(prior)]);
  assert.ok(screenTokenName('Quantum Cat', 'QCAT', { launched }).reasons.includes('duplicate_name_symbol'));
  const afterFirst = reads;
  assert.ok(afterFirst > 0);
  assert.ok(screenTokenName('Quantum Cat', 'QCAT', { launched }).reasons.includes('duplicate_name_symbol'));
  assert.equal(reads, afterFirst);
  // A mutable array is never cached: in-place edits are seen.
  const mutable = [{ name: 'Other', symbol: 'OTH' }];
  assert.equal(screenTokenName('Quantum Cat', 'QCAT', { launched: mutable }).ok, true);
  mutable[0] = { name: 'Quantum Cat', symbol: 'QCAT' };
  assert.ok(
    screenTokenName('Quantum Cat', 'QCAT', { launched: mutable }).reasons.includes('duplicate_name_symbol'),
  );
});

test('pass 27: crypto signs and IPA/hooked lookalikes fold to reserved skeletons', () => {
  assert.equal(skeleton('\u20bfitcoin'), 'bitcoin');
  assert.equal(skeleton('USD\u20ae'), 'usdt');
  assert.equal(skeleton('\u039eTH'), 'eth');
  assert.equal(skeleton('Bin\u0251nce'), 'binance');
  assert.equal(skeleton('PQL\u0251unch'), 'pqlaunch');
  assert.equal(skeleton('\u01adether'), 'tether');
  assert.equal(skeleton('\u03d0inance'), 'binance');
  assert.ok(screenTokenName('\u20bfitcoin', 'XYZ').reasons.includes('reserved_name'));
  assert.ok(screenTokenName('Totally Legit', 'USD\u20ae').reasons.includes('reserved_symbol'));
});

test('pass 27: malformed screening options fail closed, never throw', () => {
  for (const options of [null, 'nope', [], { extraReserved: 'binance' },
    { extraBrands: 5 }, { extraReserved: [42] }, { extraBrands: ['!!!'] }]) {
    const r = screenTokenName('Quantum Cat', 'QCAT', options);
    assert.equal(r.ok, false);
    assert.ok(r.reasons.includes('invalid_screening_options'));
  }
  assert.equal(screenTokenName('Quantum Cat', 'QCAT',
    { extraReserved: ['Quantum Cat'] }).ok, false);
});

test('pass 34: remaining Greek, currency/math signs, emoji letters fold', () => {
  assert.equal(skeleton('\u03b2itcoin'), 'bitcoin');
  assert.equal(skeleton('Bi\u03b7ance'), 'binance');
  assert.equal(skeleton('bitc\u03c3in'), 'bitcoin');
  assert.equal(skeleton('\u20acthereum'), 'ethereum');
  assert.equal(skeleton('binan\u00a2e'), 'binance');
  assert.equal(skeleton('\u00b5sdt'), 'usdt');
  assert.equal(skeleton('\u2211thereum'), 'ethereum');
  assert.equal(skeleton('\u{1F171}inance'), 'binance');
  assert.ok(screenTokenName('\u03b2itcoin', 'XYZ').reasons.includes('reserved_name'));
  assert.ok(screenTokenName('Totally Legit', 'USD\u00a2').reasons.includes('reserved_symbol'));
});

test('pass 34: impersonation affixes compose; unknown options fail closed', () => {
  for (const name of ['OfficialRealBTC', 'RealOfficialUSDT',
    'BTCVerifiedOfficial', 'TheRealBTC', 'TheBTC']) {
    assert.ok(
      screenTokenName(name, 'XYZ').reasons.includes('reserved_name'), name);
  }
  // Generic names that merely start with an affix stay allowed.
  assert.equal(screenTokenName('RealCat', 'RCAT').ok, true);
  assert.equal(screenTokenName('Theatre Cat', 'TCAT').ok, true);
  // Typo'd option key: the reservation must not silently vanish.
  const r = screenTokenName('MyCoin', 'MYC', { extraReservedd: ['mycoin'] });
  assert.equal(r.ok, false);
  assert.ok(r.reasons.includes('invalid_screening_options'));
});

test('pass 34: frozen extras skeletonized once, mutable extras re-read', () => {
  let reads = 0;
  const frozen = [];
  Object.defineProperty(frozen, '0', {
    enumerable: true,
    get() { reads += 1; return 'Quantum Cat'; },
  });
  frozen.length = 1;
  Object.freeze(frozen);
  assert.equal(screenTokenName('Quantum Cat', 'QCAT',
    { extraReserved: frozen }).ok, false);
  const afterFirst = reads;
  assert.ok(afterFirst > 0);
  assert.equal(screenTokenName('Quantum Cat', 'QCAT',
    { extraReserved: frozen }).ok, false);
  assert.equal(reads, afterFirst);
  const mutable = ['Other'];
  assert.equal(screenTokenName('Quantum Cat', 'QCAT',
    { extraReserved: mutable }).ok, true);
  mutable[0] = 'Quantum Cat';
  assert.equal(screenTokenName('Quantum Cat', 'QCAT',
    { extraReserved: mutable }).ok, false);
});

test('pass 43: letterlike/Cherokee/Arabic-digit lookalikes fold; never throws', () => {
  assert.equal(skeleton('\u00a9ake'), 'cake');
  assert.equal(skeleton('B\u13cfnance'), 'binance');
  assert.equal(skeleton('\ua4d0inance'), 'binance');
  assert.equal(skeleton('B\u0661nance'), 'binance');
  assert.equal(skeleton('\u0668itcoin'), 'bitcoin');
  assert.equal(skeleton('B\u057dsd'), 'busd');
  assert.ok(screenTokenName('\u00a9ake', 'XYZ').reasons.includes('reserved_name'));
  assert.ok(screenTokenName('B\u13cfnance', 'XYZ').reasons.includes('reserved_name'));
  // Throwing getters / Proxy options fail closed, never throw.
  for (const options of [
    { get launched() { throw new Error('boom'); } },
    new Proxy({}, { ownKeys() { throw new Error('boom'); } }),
  ]) {
    const r = screenTokenName('Quantum Cat', 'QCAT', options);
    assert.equal(r.ok, false);
    assert.ok(r.reasons.includes('invalid_screening_options'));
  }
  const badEntry = screenTokenName('Quantum Cat', 'QCAT', {
    launched: [{ get name() { throw new Error('boom'); }, symbol: 'QCAT' }],
  });
  assert.ok(badEntry.reasons.includes('invalid_launched_index'));
  // Frozen array of mutable entries is not cached: an in-place
  // edit to the duplicate pair is seen on the next screen.
  const entry = { name: 'Other', symbol: 'OTH' };
  const launched = Object.freeze([entry]);
  assert.equal(screenTokenName('Quantum Cat', 'QCAT', { launched }).ok, true);
  entry.name = 'Quantum Cat';
  entry.symbol = 'QCAT';
  assert.ok(
    screenTokenName('Quantum Cat', 'QCAT', { launched })
      .reasons.includes('duplicate_name_symbol'),
  );
});

test('pass 53: wrapped tickers, wrapped affix, 9->q, stroked t', () => {
  assert.ok(screenTokenName('Wrapped BTC', 'WBTC').reasons.includes('reserved_symbol'));
  assert.ok(screenTokenName('Some Coin', 'WETH').reasons.includes('reserved_symbol'));
  assert.ok(screenTokenName('Wrapped BTC', 'XYZ').reasons.includes('reserved_name'));
  assert.ok(screenTokenName('Wrapped USDT', 'XYZ').reasons.includes('reserved_name'));
  assert.equal(skeleton('P9Launch'), 'pqlaunch');
  assert.equal(screenTokenName('P9Launch', 'P9L').ok, false);
  assert.equal(skeleton('ŧether'), 'tether');
  assert.equal(screenTokenName('ŧether', 'XYZ').ok, false);
  // Ordinary wrapped-food meme names still pass.
  assert.equal(screenTokenName('Wrapped Taco', 'WTACO').ok, true);
});

test('pass 58: hooked/barred Latin and Lisu/Cherokee lookalikes fold', () => {
  // Verified bypasses: each rendered as the reserved identity
  // but skeletoned past the screen. Uppercase forms lower to
  // the folded keys (Ƃ->ƃ, Ȼ->ȼ, Ǝ->ǝ, Ⱦ->ⱦ).
  for (const [name, skel] of [
    ['\u0182inance', 'binance'], // Ƃinance
    ['Binan\u023ce', 'binance'], // Binanȼe
    ['Binanc\u018e', 'binance'], // BinancƎ
    ['\u023eether', 'tether'], // Ⱦether
    ['\u023bake', 'cake'], // Ȼake
    ['\ua4d1QLaunch', 'pqlaunch'], // ꓑQLaunch (Lisu P)
    ['PQ\ua4e1aunch', 'pqlaunch'], // PQꓡaunch (Lisu L)
    ['Bi\ua4e0ance', 'binance'], // Biꓠance (Lisu N; ꓠ renders as N, not Q)
  ]) {
    assert.equal(skeleton(name), skel, name);
    assert.equal(screenTokenName(name, 'XYZ').ok, false, name);
  }
  for (const [symbol, skel] of [
    ['USD\u023b', 'usdc'], // USDȻ
    ['\u0182NB', 'bnb'], // ƂNB
    ['W\u0182TC', 'wbtc'], // WƂTC
  ]) {
    assert.equal(skeleton(symbol), skel, symbol);
    assert.ok(
      screenTokenName('Quantum Cat', symbol).reasons.includes('reserved_symbol'),
      symbol,
    );
  }
  // Wider Lisu audit: Fraser letters that render as ASCII fold
  // (ꓔ=T, ꓗ=K, ꓚ=C, ꓢ=S, ꓨ is mirrored and does not fold).
  assert.equal(skeleton('\ua4d4\ua4d7\ua4da\ua4e2'), 'tkcs');
  assert.equal(skeleton('P\ua4e0Launch'), 'pnlaunch');
  // Wider Cherokee audit: Ꮋ=H, Ꮓ=Z, Ꮢ=R, Ꮲ=P were unfolded.
  assert.equal(skeleton('Et\u13bbereum'), 'ethereum');
  assert.equal(screenTokenName('Et\u13bbereum', 'XYZ').ok, false);
  assert.equal(skeleton('\u13c3\u13d2\u13e2'), 'zrp');
  // Ordinary names are untouched by the new folds.
  assert.equal(screenTokenName('Quantum Cat', 'QCAT').ok, true);
});
