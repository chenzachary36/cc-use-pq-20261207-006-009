import assert from 'node:assert/strict';
import test from 'node:test';
import { compile, differences, matchRules } from '../planner/policy.js';
import { effectiveChanges } from '../planner/impact.js';
import { address, contains, overlap, subnet } from '../planner/net.js';
import { topology } from '../planner/inventory.js';
import { activate, begin, draft, farm, lane, rule, tuple } from './support.js';

test('IPv4 ranges use inclusive boundaries, canonical masks and no ambiguous octets', () => {
  const block = subnet('10.4.1.0/24');
  assert.ok(contains(block, address('10.4.1.0')));
  assert.ok(contains(block, address('10.4.1.255')));
  assert.ok(!contains(block, address('10.4.2.0')));
  assert.ok(overlap(block, subnet('10.4.1.128/25')));
  assert.ok(!overlap(block, subnet('10.4.2.0/24')));
  for (const bad of ['10.4.1.1/24', '10.4.01.0/24', '10.4.1.0/024', '10.4.1.0/33', '10.4.1.0/0']) {
    assert.throws(() => subnet(bad), { code: 'INPUT' });
  }
});

test('inventory rejects overlapping address space, missing protected zones and duplicate public identities', (t) => {
  const env = farm(t);
  const inventory = structuredClone(env.config.inventory);
  inventory.zones.push({ id: 'other', cidr: '10.4.1.0/28' });
  assert.throws(() => topology(inventory), { code: 'TOPOLOGY' });
  inventory.zones.pop();
  inventory.guards[0].to = 'other';
  assert.throws(() => topology(inventory), { code: 'TOPOLOGY' });
  inventory.guards[0].to = 'field';
  inventory.nodes[1].key = inventory.nodes[0].key;
  assert.throws(() => topology(inventory), { code: 'INPUT' });
});

test('compiler detects partial guard overlap and mandatory probes independently', (t) => {
  const env = farm(t);
  const result = env.center.propose(draft({ rules: [rule('bad-allow', 23, 40)] }));
  assert.deepEqual(result.issues, [
    { code: 'GUARD_OVERLAP', rule: 'bad-allow', guard: 'ssh-isolated' },
    { code: 'PROBE_MISMATCH', probe: 'status-ok', expected: 'allow', actual: 'deny' },
  ]);
  assert.throws(() => env.center.begin({ draft: result.digest }), { code: 'BLOCKED' });
  const edged = env.center.propose(draft({ rules: [rule('status-port', 8443, 8443), rule('safe-range', 24, 40)] }));
  assert.deepEqual(edged.issues, []);
  assert.equal(edged.observations.find((item) => item.id === 'ssh-deny').actual, 'deny');
});

test('negative policy wins and network direction is part of a rule match', (t) => {
  const env = farm(t);
  const inventory = topology(env.config.inventory);
  const result = compile(inventory, draft({ rules: [
    rule('allowed', 8400, 8499),
    rule('block-subset', 8444, 8450, { effect: 'deny' }),
  ] }));
  assert.equal(matchRules(result.rules, lane, 8443).effect, 'allow');
  assert.deepEqual(matchRules(result.rules, lane, 8445), { effect: 'deny', rule: 'block-subset' });
  assert.deepEqual(matchRules(result.rules, { ...lane, from: 'field', to: 'staff' }, 8443),
    { effect: 'deny', rule: null });
  assert.deepEqual(matchRules(result.rules, { ...lane, protocol: 'udp' }, 8443), { effect: 'deny', rule: null });
});

test('capacity and assignment only count rules incident to the gateway own zone', (t) => {
  const env = farm(t, (config) => {
    config.inventory.nodes[0].budget = 2;
    config.inventory.nodes[1].budget = 3;
  });
  const scoped = env.center.propose(draft({ rules: [
    rule('status-port', 8443, 8443),
    rule('staff-guest-a', 9120, 9120, { to: 'guest' }),
    rule('staff-guest-b', 9122, 9122, { to: 'guest' }),
  ] }));
  assert.deepEqual(scoped.issues, []);
  assert.equal(scoped.assignments['edge-a'].rules.length, 1);
  assert.equal(scoped.assignments['edge-b'].rules.length, 3);
  const exceeded = env.center.propose(draft({ rules: [...scoped.rules.map((r) => ({
    ...r, ports: { start: r.ports.start, end: r.ports.stop },
  })), rule('staff-guest-c', 9123, 9123, { to: 'guest' })] }));
  assert.deepEqual(exceeded.issues, [{ code: 'RULE_BUDGET', node: 'edge-b', required: 4, budget: 3 }]);
});

test('same normalized policy has stable digest, and diff separates modifications from new identifiers', (t) => {
  const env = farm(t);
  const inventory = topology(env.config.inventory);
  const prior = compile(inventory, draft({ rules: [rule('status-port', 8443, 8443), rule('old', 8451, 8451)] }));
  const reordered = compile(inventory, draft({ rules: [rule('old', 8451, 8451), rule('status-port', 8443, 8443)] }));
  assert.equal(reordered.digest, prior.digest);
  const result = compile(inventory, draft({ rules: [rule('status-port', 8443, 8450), rule('extra', 9000, 9010)] }));
  const diff = differences(prior, result);
  assert.deepEqual(diff.added, ['extra']);
  assert.deepEqual(diff.removed, ['old']);
  assert.deepEqual(diff.modified, ['status-port']);
  assert.equal(diff.nodes.length, 2);
});

test('impact computes effective intervals and collapses only adjacent identical outcomes', (t) => {
  const env = farm(t);
  const original = env.center.propose(draft({ rules: [rule('status', 8440, 8450)] }));
  const revised = env.center.propose(draft({ rules: [
    rule('status', 8441, 8460), rule('override', 8444, 8448, { effect: 'deny' }),
  ] }));
  const changes = effectiveChanges(original.rules, revised.rules);
  assert.deepEqual(changes, [
    { ...lane, start: 8440, stop: 8440, before: 'allow', after: 'deny' },
    { ...lane, start: 8444, stop: 8448, before: 'allow', after: 'deny' },
    { ...lane, start: 8451, stop: 8460, before: 'deny', after: 'allow' },
  ]);
  assert.deepEqual(effectiveChanges(original.rules, original.rules.map((value) => ({
    ...value, reason: '文字调整',
  }))), []);
});

test('impact distinguishes a confirmed installed baseline from currently usable policy', (t) => {
  const env = farm(t);
  const release = begin(env);
  activate(env.center, release, env.a, env.b);
  const candidate = env.center.propose(draft({ rules: [rule('status-port', 8443, 8445)] }));
  const valid = env.center.impacts({ draft: candidate.digest }).nodes[0];
  assert.equal(valid.base, release);
  assert.equal(valid.usable, true);
  assert.equal(valid.newlyAllowedPorts, 2);
  assert.equal(valid.newlyDeniedPorts, 0);
  assert.equal(env.a.observe(tuple).effect, 'allow');
  env.advance(5000);
  const expired = env.center.impacts({ draft: candidate.digest }).nodes[0];
  assert.equal(expired.usable, false);
  assert.equal(expired.base, release);
  assert.equal(expired.newlyAllowedPorts, 3);
  assert.equal(env.a.observe(tuple).reason, 'EXPIRED');
});
