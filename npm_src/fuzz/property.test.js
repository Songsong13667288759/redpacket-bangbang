#!/usr/bin/env node
'use strict';
/**
 * Deterministic property-based / fuzz suite for the three npm layers.
 *
 * Dev-only: fast-check is never imported by the runtime engine, CLI or
 * host-adapter packages. CI installs it from a fully pinned lockfile with
 * --ignore-scripts; the local offline plugin itself remains zero-dependency.
 *
 * Scorecard Fuzzing detection: require('fast-check') in a *.js source file.
 */
const assert = require('assert');
const crypto = require('crypto');
const fc = require('fast-check');
const ENGINE = require('../engine/index.js');
const CLI = require('../cli/index.js');
const HOST = require('../host-adapter/index.js');

const RUNS = 200;
const SEED = 20270102;
const PARAM = { numRuns: RUNS, seed: SEED, endOnFailure: true };

const arbText = fc.string({ maxLength: 128 });
const arbJson = fc.jsonValue({ maxDepth: 4 });
const arbRows = fc.array(
  fc.record({
    id: fc.string({ minLength: 1, maxLength: 32 }).filter(s => s.trim().length > 0),
    name: fc.string({ minLength: 1, maxLength: 32 }).filter(s => s.trim().length > 0),
    marketCap: fc.double({ min: 0, max: 1e12, noNaN: true, noDefaultInfinity: true }),
    industry: fc.string({ maxLength: 24 })
  }),
  { maxLength: 120 }
);
const arbArgv = fc.array(arbText, { maxLength: 8 });

const suites = [
  ['engine.sha256Hex matches Node crypto for arbitrary UTF-8 strings',
    arbText, s => assert.strictEqual(
      ENGINE.sha256Hex(s),
      crypto.createHash('sha256').update(s, 'utf8').digest('hex'))],

  ['engine.hmacSha256Hex matches Node crypto for arbitrary key/message',
    fc.tuple(fc.string({ maxLength: 200 }), arbText), ([k, m]) => assert.strictEqual(
      ENGINE.hmacSha256Hex(k, m),
      crypto.createHmac('sha256', k).update(m, 'utf8').digest('hex'))],

  ['engine.canonicalJson is deterministic and key-order independent',
    arbJson, v => {
      const a = ENGINE.canonicalJson(v);
      assert.strictEqual(a, ENGINE.canonicalJson(v));
      assert.deepStrictEqual(JSON.parse(a), v);
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        const reversed = {};
        Object.keys(v).reverse().forEach(k => { reversed[k] = v[k]; });
        assert.strictEqual(ENGINE.canonicalJson(reversed), a);
      }
    }],

  ['engine.rankByMarketCap is monotone, bounded and never unlocks a gate',
    fc.tuple(arbRows, fc.integer({ min: 1, max: 150 })), ([rows, limit]) => {
      const out = ENGINE.rankByMarketCap(rows, limit);
      assert.strictEqual(out.count, Math.min(rows.length, ENGINE.MAX_ROWS, limit));
      assert.strictEqual(out.rows.length, out.count);
      for (let i = 1; i < out.rows.length; i += 1) {
        assert.ok(out.rows[i - 1].marketCap >= out.rows[i].marketCap);
      }
      out.rows.forEach((r, idx) => assert.strictEqual(r.rank, idx + 1));
      assert.strictEqual(out.requiresUserImport, true);
      assert.strictEqual(out.isObjectiveTop100, false);
      assert.strictEqual(out.rankSignalAffectsObjectiveTop100, false);
      assert.strictEqual(out.honestBoundary.publicLaunchAllowed, false);
      assert.strictEqual(out.honestBoundary.productionReadinessGate, 'blocked');
    }],

  ['engine.blindCommitments are deterministic, salt-sensitive and statistics-only',
    fc.tuple(
      fc.array(fc.record({ channel: fc.constantFrom('A', 'B', 'C'),
        payload: arbJson }), { maxLength: 10 }),
      fc.string({ minLength: 1, maxLength: 32 }).filter(s => s.trim().length > 0),
      fc.string({ minLength: 1, maxLength: 32 }).filter(s => s.trim().length > 0)
    ), ([channels, salt, otherSalt]) => {
      const r1 = ENGINE.blindCommitments(channels, salt);
      const r2 = ENGINE.blindCommitments(channels, salt);
      assert.deepStrictEqual(r1, r2);
      assert.strictEqual(r1.statisticsOnly, true);
      assert.strictEqual(r1.isSortProof, false);
      assert.strictEqual(r1.isPayoutProof, false);
      assert.strictEqual(r1.isGateProof, false);
      if (salt !== otherSalt && channels.length > 0) {
        const r3 = ENGINE.blindCommitments(channels, otherSalt);
        assert.notDeepStrictEqual(r1.commitments, r3.commitments);
      }
      r1.commitments.forEach(c => assert.match(c.commitment, /^[0-9a-f]{64}$/));
    }],

  ['engine.aggregateSlots sums channel counts without rank key',
    fc.array(fc.record({
      slot: fc.integer({ min: 0, max: 8759 }),
      counts: fc.record({ A: fc.integer({ min: 0, max: 1000 }),
        B: fc.integer({ min: 0, max: 1000 }), C: fc.integer({ min: 0, max: 1000 }) })
    }), { maxLength: 12 }).map(slots => {
      const seen = new Set();
      return slots.filter(s => { if (seen.has(s.slot)) return false; seen.add(s.slot); return true; });
    }), slots => {
      const out = ENGINE.aggregateSlots(slots);
      assert.strictEqual(out.slotCount, slots.length);
      assert.strictEqual(out.rankKeyProhibited, true);
      assert.strictEqual(out.totalEvents, out.channelTotals.A + out.channelTotals.B + out.channelTotals.C);
      assert.strictEqual(out.honestBoundary.publicLaunchAllowed, false);
    }],

  ['cli.parseArgs / formatResult never crash on arbitrary argv',
    arbArgv, argv => {
      const parsed = CLI.parseArgs(argv);
      assert.strictEqual(typeof parsed.command, 'string');
      assert.strictEqual(typeof parsed.error, 'string');
      assert.ok(parsed.options.limit >= 1 && parsed.options.limit <= 100);
      const text = CLI.formatResult('board', { ok: true, payload: parsed });
      assert.strictEqual(typeof text, 'string');
      assert.ok(text.length > 0);
    }],

  ['host-adapter.assertLoopback accepts only loopback hosts',
    fc.oneof(fc.constantFrom('127.0.0.1', 'localhost', '::1'),
      fc.string({ minLength: 1, maxLength: 40 }).filter(s => !['127.0.0.1', 'localhost', '::1'].includes(s))),
    host => {
      const allowed = ['127.0.0.1', 'localhost', '::1'].includes(host);
      let ok = true;
      try { HOST.assertLoopback(host); } catch (_) { ok = false; }
      assert.strictEqual(ok, allowed);
    }],
];

let cases = 0;
for (const [name, arb, check] of suites) {
  fc.assert(fc.property(arb, check), Object.assign({}, PARAM, { description: name }));
  cases += RUNS;
}
console.log(JSON.stringify({
  artifact: 'redpacket_bangbang_fast_check_property_fuzz',
  framework: 'fast-check',
  version: '3.23.2',
  seed: SEED,
  numRunsPerProperty: RUNS,
  properties: suites.length,
  cases: cases,
  ok: true,
  runtimeDependencies: 0,
  unlocksNoGate: true
}));
