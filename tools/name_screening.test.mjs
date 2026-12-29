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
