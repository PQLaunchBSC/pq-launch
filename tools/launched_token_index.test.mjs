// Tests for tools/launched_token_index.mjs.
// Run: node --test tools/launched_token_index.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { IssuanceLog } from './permit_signer.mjs';
import { keccak256Hex } from './keccak.mjs';
import { screenTokenName } from './name_screening.mjs';
import {
  LAUNCHED_TOPIC0,
  NAME_SELECTOR,
  SYMBOL_SELECTOR,
  LaunchedIndexError,
  decodeLaunchedLog,
  decodeAbiString,
  buildLaunchedIndex,
  reconcileLaunchedEvents,
} from './launched_token_index.mjs';

const CHAIN_ID = 97; // Chapel
const LAUNCHPAD = '0x4444444444444444444444444444444444444444';
const PERMIT = '0x3333333333333333333333333333333333333333';
const TOKEN = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const TOKEN2 = '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
const CREATOR = '0x1111111111111111111111111111111111111111';
const PARAMS_HASH = '0x' + 'cd'.repeat(32);
const PARAMS_HASH2 = '0x' + 'ef'.repeat(32);
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addrTopic = (a) => '0x' + '00'.repeat(12) + a.slice(2);

function rawLog(overrides = {}) {
  return {
    address: LAUNCHPAD,
    topics: [LAUNCHED_TOPIC0, addrTopic(TOKEN), addrTopic(CREATOR), PARAMS_HASH],
    data: '0x' + word(1),
    blockNumber: '0x64',
    blockHash: '0x' + 'aa'.repeat(32),
    transactionHash: '0x' + 'bb'.repeat(32),
    logIndex: '0x0',
    removed: false,
    ...overrides,
  };
}

const decode = (overrides) =>
  decodeLaunchedLog(rawLog(overrides), { chainId: CHAIN_ID, launchpadAddress: LAUNCHPAD });

function abiString(s) {
  const bytes = new TextEncoder().encode(s);
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
  return '0x' + word(32) + word(bytes.length) + hex.padEnd(Math.ceil(bytes.length / 32) * 64, '0');
}

test('selectors are the canonical ERC-20 metadata selectors', () => {
  assert.equal(NAME_SELECTOR, '0x06fdde03');
  assert.equal(SYMBOL_SELECTOR, '0x95d89b41');
});

test('decodes a well-formed Launched log', () => {
  const event = decode();
  assert.equal(event.token, TOKEN);
  assert.equal(event.creator, CREATOR);
  assert.equal(event.launchParamsHash, PARAMS_HASH);
  assert.equal(event.nonce, '1');
  assert.equal(event.blockNumber, '100');
});

test('rejects removed, foreign, malformed logs', () => {
  const bad = [
    { removed: true },
    { address: PERMIT },
    { topics: [LAUNCHED_TOPIC0, addrTopic(TOKEN), addrTopic(CREATOR)] },
    { topics: ['0x' + '00'.repeat(32), addrTopic(TOKEN), addrTopic(CREATOR), PARAMS_HASH] },
    // non-zero address padding
    { topics: [LAUNCHED_TOPIC0, '0x' + 'ff'.repeat(12) + TOKEN.slice(2), addrTopic(CREATOR), PARAMS_HASH] },
    { data: '0x' + word(1) + word(2) },
    { data: '0x1234' },
    { blockNumber: '100' },
    { transactionHash: '0x1234' },
  ];
  for (const overrides of bad) {
    assert.throws(
      () => decode(overrides),
      (e) => e instanceof LaunchedIndexError && e.code === 'decode_error',
    );
  }
});

test('decodeAbiString round-trips and rejects malformed returns', () => {
  assert.equal(decodeAbiString(abiString('PQLaunch Chapel Test')), 'PQLaunch Chapel Test');
  assert.equal(decodeAbiString(abiString('量子猫')), '量子猫');
  assert.equal(decodeAbiString(abiString('')), '');
  const bad = [
    '0x', // empty (call to non-contract)
    '0x' + 'ab'.repeat(32), // legacy bytes32 symbol
    '0x' + word(64) + word(1) + '61'.padEnd(64, '0'), // wrong offset
    '0x' + word(32) + word(33) + '61'.padEnd(64, '0'), // length exceeds payload words
    '0x' + word(32) + word(1) + '61ff'.padEnd(64, '0'), // non-zero padding
    '0x' + word(32) + word(1) + 'ff'.padEnd(64, '0'), // invalid UTF-8
    '0x123', // odd hex
  ];
  for (const hex of bad) {
    assert.throws(
      () => decodeAbiString(hex),
      (e) => e instanceof LaunchedIndexError && e.code === 'decode_error',
    );
  }
});

test('builds a sorted index the name screen can consume', () => {
  const later = decode({
    topics: [LAUNCHED_TOPIC0, addrTopic(TOKEN2), addrTopic(CREATOR), PARAMS_HASH2],
    data: '0x' + word(2),
    blockNumber: '0x65',
  });
  const index = buildLaunchedIndex([later, decode()], {
    [TOKEN]: { name: 'Quantum Cat', symbol: 'QCAT' },
    [TOKEN2.toUpperCase().replace('0X', '0x')]: { name: 'Moon Dog', symbol: 'MDOG' },
  });
  assert.deepEqual(index.map((e) => e.symbol), ['QCAT', 'MDOG']);
  // The exact consumer: duplicate (name, symbol) is screened out,
  // same symbol with a different name stays allowed.
  assert.equal(screenTokenName('Quantum Cat', 'QCAT', { launched: index }).ok, false);
  assert.equal(screenTokenName('Other Cat', 'QCAT', { launched: index }).ok, true);
});

test('missing metadata aborts instead of serving an incomplete index', () => {
  for (const metadata of [{}, { [TOKEN]: { name: 'X' } }, { [TOKEN]: { name: '', symbol: 'X' } }]) {
    assert.throws(
      () => buildLaunchedIndex([decode()], metadata),
      (e) => e instanceof LaunchedIndexError && e.code === 'missing_metadata',
    );
  }
});

test('duplicate token or params hash aborts (on-chain impossible)', () => {
  const meta = { [TOKEN]: { name: 'A', symbol: 'A' }, [TOKEN2]: { name: 'B', symbol: 'B' } };
  const sameToken = decode({ data: '0x' + word(2), blockNumber: '0x65' });
  assert.throws(
    () => buildLaunchedIndex([decode(), sameToken], meta),
    (e) => e.code === 'duplicate_launch',
  );
  const sameParams = decode({
    topics: [LAUNCHED_TOPIC0, addrTopic(TOKEN2), addrTopic(CREATOR), PARAMS_HASH],
    data: '0x' + word(2),
    blockNumber: '0x65',
  });
  assert.throws(
    () => buildLaunchedIndex([decode(), sameParams], meta),
    (e) => e.code === 'duplicate_launch',
  );
});

test('reconcile: matched launch quiet, unmatched/mismatched alert', () => {
  const log = new IssuanceLog();
  log.append({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    issuedAt: 1_800_000_000,
    launcher: CREATOR,
    nonce: '1',
    expiry: 1_800_086_400,
    launchParamsHash: PARAMS_HASH,
    namePairHash: '0x' + 'cd'.repeat(32),
    digest: '0x' + 'ef'.repeat(32),
  });
  const ns = { chainId: CHAIN_ID, permitAddress: PERMIT };
  assert.deepEqual(reconcileLaunchedEvents([decode()], log.entries, ns), {
    matched: 1,
    alerts: [],
  });

  // Distinct token + params hash from `mismatch` below (pass 36):
  // sharing either is an on-chain-impossible duplicate launch and
  // now alarms as duplicate_launch before the mismatch check.
  const stranger = decode({
    topics: [LAUNCHED_TOPIC0, addrTopic('0xcccccccccccccccccccccccccccccccccccccccc'), addrTopic('0x2222222222222222222222222222222222222222'), '0x' + '99'.repeat(32)],
    data: '0x' + word(7),
    blockNumber: '0x66',
  });
  const mismatch = decode({
    topics: [LAUNCHED_TOPIC0, addrTopic(TOKEN2), addrTopic(CREATOR), PARAMS_HASH2],
    blockNumber: '0x67',
  });
  const { matched, alerts } = reconcileLaunchedEvents([stranger, mismatch], log.entries, ns);
  assert.equal(matched, 0);
  assert.deepEqual(alerts.map((a) => a.type), ['unmatched_launch', 'launch_params_mismatch']);

  // Wrong namespace: the entry does not count as a match.
  const other = reconcileLaunchedEvents([decode()], log.entries, {
    chainId: 56,
    permitAddress: PERMIT,
  });
  assert.equal(other.alerts[0].type, 'unmatched_launch');
});

test('pass 11: metadata byte cap, index field validation, duplicate (creator, nonce)', () => {
  const big = 'A'.repeat(2000);
  const bytes = new TextEncoder().encode(big);
  const padded = Buffer.alloc(Math.ceil(bytes.length / 32) * 32);
  Buffer.from(bytes).copy(padded);
  const hex = '0x' + word(32) + word(bytes.length) + padded.toString('hex');
  assert.throws(() => decodeAbiString(hex, 'name()'), /exceeds 1024 bytes/);
  assert.equal(decodeAbiString(hex, 'name()', 4096), big);

  const event = {
    chainId: CHAIN_ID, launchpadAddress: LAUNCHPAD, token: TOKEN, creator: CREATOR,
    launchParamsHash: PARAMS_HASH, nonce: '1', blockNumber: '110',
    blockHash: '0x' + '11'.repeat(32), transactionHash: '0x' + '22'.repeat(32),
    logIndex: '1',
  };
  const meta = new Map([[TOKEN, { name: 'Quantum Cat', symbol: 'QCAT' }]]);
  assert.throws(
    () => buildLaunchedIndex([{ ...event, nonce: 'x' }], meta),
    /nonce must be a decimal/,
  );
  assert.throws(
    () => buildLaunchedIndex([{ ...event, transactionHash: '0x1234' }], meta),
    /transactionHash/,
  );
  assert.throws(
    () => buildLaunchedIndex([{ ...event, blockNumber: 'abc' }], meta),
    /decimal/,
  );
  assert.throws(
    () => buildLaunchedIndex([event], new Map([[TOKEN, { name: 'A'.repeat(300), symbol: 'QCAT' }]])),
    /incomplete index/,
  );

  // Same (creator, nonce), different token/params: on-chain
  // impossible, must alarm as duplicate instead of matching twice.
  const second = {
    ...event, token: TOKEN2, launchParamsHash: PARAMS_HASH2,
    transactionHash: '0x' + '33'.repeat(32),
  };
  const r = reconcileLaunchedEvents([event, second], [], {
    chainId: CHAIN_ID, permitAddress: PERMIT,
  });
  assert.deepEqual(r.alerts.map((a) => a.type), ['unmatched_launch', 'duplicate_launch']);
});

test('pass 23: index/reconcile field widths capped like the state loader', () => {
  const event = {
    chainId: CHAIN_ID, launchpadAddress: LAUNCHPAD, token: TOKEN, creator: CREATOR,
    launchParamsHash: PARAMS_HASH, nonce: '1', blockNumber: '110',
    blockHash: '0x' + '11'.repeat(32), transactionHash: '0x' + '22'.repeat(32),
    logIndex: '1',
  };
  const meta = new Map([[TOKEN, { name: 'Quantum Cat', symbol: 'QCAT' }]]);
  assert.throws(
    () => buildLaunchedIndex([{ ...event, nonce: '9'.repeat(79) }], meta),
    /nonce must be a decimal/,
  );
  assert.throws(
    () => buildLaunchedIndex([{ ...event, blockNumber: '9'.repeat(21) }], meta),
    /decimal/,
  );
  assert.throws(
    () => buildLaunchedIndex([{ ...event, logIndex: '9'.repeat(21) }], meta),
    /decimal/,
  );
  assert.throws(
    () => reconcileLaunchedEvents([{ ...event, nonce: '9'.repeat(79) }], [], {
      chainId: CHAIN_ID, permitAddress: PERMIT,
    }),
    /nonce must be a decimal/,
  );
  assert.throws(() => decode({ blockNumber: '0x' + 'f'.repeat(100) }), /quantity/);
  // Launched nonce 0 is real chain state and stays indexable.
  assert.equal(buildLaunchedIndex([{ ...event, nonce: '0' }], meta)[0].nonce, '0');
});

test('pass 28: quantity value caps (uint64 block/logIndex, uint256 nonce)', () => {
  assert.throws(() => decode({ logIndex: '0x' + 'f'.repeat(64) }), /quantity/);
  assert.throws(() => decode({ blockNumber: '0x1' + '0'.repeat(16) }), /quantity/);
  const event = decode({});
  const meta = new Map([[TOKEN, { name: 'Quantum Cat', symbol: 'QCAT' }]]);
  // 78 digits can still exceed uint256; 20 digits can exceed uint64.
  assert.throws(
    () => buildLaunchedIndex([{ ...event, nonce: '9'.repeat(78) }], meta), /decimal/);
  assert.throws(
    () => buildLaunchedIndex([{ ...event, blockNumber: '9'.repeat(20) }], meta),
    /decimal/);
  assert.throws(
    () => reconcileLaunchedEvents([{ ...event, nonce: '9'.repeat(78) }], [], {
      chainId: CHAIN_ID, permitAddress: PERMIT,
    }), /nonce must be a decimal/);
});

test('pass 36: sparse shapes, metadata/position duplicates, alert authority', () => {
  const sparseTopics = rawLog();
  sparseTopics.topics = [LAUNCHED_TOPIC0, addrTopic(TOKEN), , PARAMS_HASH];
  assert.throws(
    () => decodeLaunchedLog(sparseTopics, { chainId: CHAIN_ID, launchpadAddress: LAUNCHPAD }),
    (e) => e instanceof LaunchedIndexError && e.code === 'decode_error',
  );
  assert.throws(() => decode({ removed: 'true' }), (e) => e.code === 'decode_error');
  assert.throws(
    () => reconcileLaunchedEvents([,], [], { chainId: CHAIN_ID, permitAddress: PERMIT }),
    (e) => e.code === 'decode_error',
  );

  // Case-variant duplicate metadata keys silently overwrote.
  assert.throws(
    () => buildLaunchedIndex([decode()], {
      [TOKEN]: { name: 'Good', symbol: 'GOOD' },
      ['0x' + 'AA'.repeat(20)]: { name: 'Evil', symbol: 'EVIL' },
    }),
    (e) => e.code === 'invalid_params',
  );
  // Two launches at one (blockNumber, logIndex) position.
  const samePosition = decode({
    topics: [LAUNCHED_TOPIC0, addrTopic(TOKEN2), addrTopic(CREATOR), PARAMS_HASH2],
    data: '0x' + word(2),
  });
  assert.throws(
    () => buildLaunchedIndex([decode(), samePosition], {
      [TOKEN]: { name: 'A', symbol: 'A' },
      [TOKEN2]: { name: 'B', symbol: 'B' },
    }),
    (e) => e.code === 'duplicate_launch',
  );

  // Alert type cannot be overwritten by the event; duplicate
  // token across (creator, nonce) pairs alarms in reconcile too.
  const hostile = { ...decode(), type: 'matched_ok', note: 'x'.repeat(1000) };
  const r1 = reconcileLaunchedEvents([hostile], [], { chainId: CHAIN_ID, permitAddress: PERMIT });
  assert.equal(r1.alerts[0].type, 'unmatched_launch');
  assert.equal('note' in r1.alerts[0], false);
  const second = decode({
    topics: [LAUNCHED_TOPIC0, addrTopic(TOKEN), addrTopic('0x2222222222222222222222222222222222222222'), PARAMS_HASH2],
    data: '0x' + word(9),
    blockNumber: '0x65',
  });
  const r2 = reconcileLaunchedEvents([decode(), second], [], {
    chainId: CHAIN_ID, permitAddress: PERMIT,
  });
  assert.deepEqual(r2.alerts.map((a) => a.type), ['unmatched_launch', 'duplicate_launch']);

  // Duplicate (launcher, nonce) log entries are invalid_log, not
  // last-wins matched.
  const log = new IssuanceLog();
  const fields = {
    chainId: CHAIN_ID, permitAddress: PERMIT, issuedAt: 1_800_000_000,
    launcher: CREATOR, nonce: '1', expiry: 1_800_086_400,
    namePairHash: '0x' + 'cd'.repeat(32), digest: '0x' + 'ef'.repeat(32),
  };
  log.append({ ...fields, launchParamsHash: PARAMS_HASH });
  // Pass 42: append itself refuses the duplicate; hand-chain it
  // as a forged/buggy snapshot would carry it.
  assert.throws(() => log.append(
    { ...fields, issuedAt: 1_800_000_001, launchParamsHash: PARAMS_HASH2 }));
  const [first] = log.entries;
  const dup = {
    ...first, seq: 2, issuedAt: 1_800_000_001,
    launchParamsHash: PARAMS_HASH2, prevHash: first.entryHash,
  };
  dup.entryHash = keccak256Hex(new TextEncoder().encode([
    dup.seq, dup.chainId, dup.permitAddress, dup.issuedAt, dup.launcher,
    dup.nonce, dup.expiry, dup.launchParamsHash, dup.namePairHash,
    dup.digest, dup.prevHash,
  ].join('|')));
  assert.throws(
    () => reconcileLaunchedEvents([decode()], [first, dup], {
      chainId: CHAIN_ID, permitAddress: PERMIT,
    }),
    (e) => e.code === 'invalid_log',
  );
});

test('pass 40: zero token/creator/params-hash/hashes are decode errors', () => {
  const zeroHash = '0x' + '00'.repeat(32);
  const bad = [
    { topics: [LAUNCHED_TOPIC0, addrTopic('0x' + '00'.repeat(20)), addrTopic(CREATOR), PARAMS_HASH] },
    { topics: [LAUNCHED_TOPIC0, addrTopic(TOKEN), addrTopic('0x' + '00'.repeat(20)), PARAMS_HASH] },
    { topics: [LAUNCHED_TOPIC0, addrTopic(TOKEN), addrTopic(CREATOR), zeroHash] },
    { transactionHash: zeroHash },
    { blockHash: zeroHash },
  ];
  for (const overrides of bad) {
    assert.throws(
      () => decode(overrides),
      (e) => e instanceof LaunchedIndexError && e.code === 'decode_error',
      JSON.stringify(overrides),
    );
  }
  // The index builder refuses zero hashes too, so a hand-fed event
  // cannot reach the listing the API would 503 (pass 34).
  const event = decode();
  for (const field of ['transactionHash', 'launchParamsHash']) {
    assert.throws(
      () => buildLaunchedIndex(
        [{ ...event, [field]: zeroHash }],
        { [TOKEN]: { name: 'Quantum Cat', symbol: 'QCAT' } },
      ),
      (e) => e instanceof LaunchedIndexError && e.code === 'decode_error',
      field,
    );
  }
});

test('pass 43: zero params, foreign chain stamp, malformed prefix entries', () => {
  const zeroHash = '0x' + '00'.repeat(32);
  const ns = { chainId: CHAIN_ID, permitAddress: PERMIT };
  const event = decode();
  assert.throws(
    () => reconcileLaunchedEvents([{ ...event, launchParamsHash: zeroHash }], [], ns),
    (e) => e instanceof LaunchedIndexError && e.code === 'decode_error',
  );
  // Above-uint64 placement / zero hashes are omitted from alerts.
  const r = reconcileLaunchedEvents([{
    ...event, blockNumber: '99999999999999999999',
    blockHash: zeroHash, transactionHash: zeroHash,
  }], [], ns);
  assert.equal('blockNumber' in r.alerts[0], false);
  assert.equal('blockHash' in r.alerts[0], false);
  assert.equal('transactionHash' in r.alerts[0], false);
  // A foreign-chain-stamped event never matches this deployment's
  // log entry, even with identical creator/nonce/params.
  const log = new IssuanceLog();
  log.append({
    chainId: CHAIN_ID, permitAddress: PERMIT, issuedAt: 1_800_000_000,
    launcher: CREATOR, nonce: '1', expiry: 1_800_086_400,
    launchParamsHash: PARAMS_HASH, namePairHash: '0x' + 'cd'.repeat(32),
    digest: '0x' + 'ef'.repeat(32),
  });
  const foreign = reconcileLaunchedEvents(
    [{ ...event, chainId: 56 }], log.entries, ns);
  assert.equal(foreign.matched, 0);
  assert.equal(foreign.alerts[0].type, 'unmatched_launch');
  // A malformed trusted-prefix entry is invalid_log, not a raw
  // TypeError from toLowerCase.
  const tip = '0x' + 'aa'.repeat(32);
  assert.throws(
    () => reconcileLaunchedEvents([], [{ entryHash: tip, chainId: CHAIN_ID, permitAddress: 5 }], {
      ...ns, verifiedLogPrefix: { length: 1, tip },
    }),
    (e) => e instanceof LaunchedIndexError && e.code === 'invalid_log',
  );
  // Non-string decodeAbiString field stays a coded decode_error.
  assert.throws(
    () => decodeAbiString('0x', Symbol('x')),
    (e) => e instanceof LaunchedIndexError && e.code === 'decode_error',
  );
});
