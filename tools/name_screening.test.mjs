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

test('protected brand inside name rejected; symbol substring is not', () => {
  const r = screenTokenName('Binance Official Coin', 'BOC');
  assert.equal(r.ok, false);
  assert.ok(r.reasons.includes('protected_brand_in_name'));
  assert.ok(screenTokenName('B1nance Rewards', 'BRW').reasons.includes('protected_brand_in_name'));
  // Short symbols colliding as substrings do not block.
  assert.equal(screenTokenName('Quantum Cat', 'QBINANCE').ok, true);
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
  assert.deepEqual(screenTokenName('!!!', 'QCAT').reasons, ['empty_skeleton']);
  assert.equal(screenTokenName('Quantum Cat', null).ok, false);
  const r = screenTokenName('Flap Clone', 'FLAPC', { extraBrands: ['Flap'] });
  assert.ok(r.reasons.includes('protected_brand_in_name'));
  assert.ok(
    screenTokenName('Moon', 'MOON', { extraReserved: ['moon'] }).reasons.includes('reserved_symbol'),
  );
});
