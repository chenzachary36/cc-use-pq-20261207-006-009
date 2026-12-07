import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { spawnSync } from 'node:child_process';
import { writeFileSync, statSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { keypair, signed } from '../shared/values.js';
import { recoveryType, types } from '../rollout/messages.js';
import { activate, approveActivation, begin, draft, farm, stage, tuple, NOW } from './support.js';

test('expired partially activated campaigns preserve per-node actual bases and accept late real receipts', (t) => {
  const env = farm(t);
  const version = begin(env);
  const permits = approveActivation(env.center, version, env.a, env.b);
  const late = env.a.activate(permits[0]);
  assert.throws(() => env.b.expiryEvidence({ release: version }), { code: 'STATE' });
  env.advance(5000);
  assert.equal(env.a.observe(tuple).reason, 'EXPIRED');
  assert.throws(() => env.b.activate(permits[1]), { code: 'CLOCK' });
  const oa = env.a.expiryEvidence({ release: version });
  const ob = env.b.expiryEvidence({ release: version });
  assert.equal(env.center.reconcile(oa).status, 'activating');
  assert.equal(env.center.reconcile(ob).status, 'expired');
  const two = begin(env, draft({ description: '独立基线重新发布' }));
  const bases = env.center.releaseInfo(two).targets.map((node) => node.base);
  assert.deepEqual(bases, [version, 0]);
  activate(env.center, two, env.a, env.b);
  assert.equal(env.center.receive(late).status, 'expired');
  const three = begin(env, draft({ description: '下一次发布' }));
  assert.deepEqual(env.center.releaseInfo(three).targets.map((node) => node.base), [two, two]);
});

test('expiry evidence cannot contradict a previously verified active receipt', (t) => {
  const env = farm(t);
  const release = begin(env);
  const permits = approveActivation(env.center, release, env.a, env.b);
  env.center.receive(env.a.activate(permits[0]));
  env.advance(5000);
  const evidence = env.a.expiryEvidence({ release });
  const different = signed(recoveryType, { ...evidence.payload, current: 0 }, env.keys['edge-a'].private);
  assert.throws(() => env.center.reconcile(different), { code: 'RECEIPT_CONFLICT' });
  assert.equal(env.center.reconcile(env.b.expiryEvidence({ release })).status, 'expired');
});

test('closing both databases retains exact same prepared packet, active version and historical flow evidence', (t) => {
  const env = farm(t);
  const release = begin(env);
  stage(env.center, env.a, release);
  stage(env.center, env.b, release);
  const original = env.center.packageFor({ release, node: 'edge-a' });
  env.close(env.center);
  env.close(env.a);
  const center = env.controller();
  const a = env.edge('edge-a');
  assert.deepEqual(center.packageFor({ release, node: a.node }), original);
  const permits = center.authorize({ release }).permits;
  center.receive(a.activate(permits[0]));
  center.receive(env.b.activate(permits[1]));
  assert.equal(a.observe(tuple).effect, 'allow');
  env.close(a);
  const reopened = env.edge('edge-a');
  assert.equal(reopened.observations()[0].version, release);
  assert.equal(reopened.status().active, release);
  assert.equal(center.verify().targets, 2);
  assert.equal(reopened.verify().active, release);
});

test('local clock rollback cannot restore a prior validity period through the record entrypoint', (t) => {
  const env = farm(t);
  const release = begin(env);
  activate(env.center, release, env.a, env.b);
  env.advance(5000);
  assert.equal(env.a.observe(tuple).reason, 'EXPIRED');
  const reverted = env.edge('edge-a', () => NOW);
  const before = reverted.verify().audit;
  assert.throws(() => reverted.observe(tuple), { code: 'CLOCK' });
  assert.deepEqual(reverted.verify().audit, before);
  assert.equal(reverted.observations().length, 1);
});

test('traffic between different or unknown zones is denied at the wrong gateway', (t) => {
  const env = farm(t);
  const release = begin(env);
  activate(env.center, release, env.a, env.b);
  assert.equal(env.a.observe({ ...tuple, destination: '10.4.3.5' }).reason, 'OUTSIDE_ZONE');
  assert.equal(env.a.observe({ ...tuple, source: '10.4.1.3' }).reason, 'OUTSIDE_ZONE');
  assert.equal(env.a.observe({ ...tuple, source: '10.99.1.2' }).reason, 'OUTSIDE_ZONE');
  assert.equal(env.a.observe({ ...tuple, protocol: 'udp' }).reason, 'DEFAULT_DENY');
  assert.deepEqual(env.a.observations({ after: 1, limit: 2 }).map((row) => row.id), [2, 3]);
});

test('signed bundle still must match local capacity and a fresh baseline', (t) => {
  const env = farm(t);
  const release = begin(env);
  const packet = env.center.packageFor({ release, node: 'edge-a' });
  const changed = { ...packet.payload, assignment: { ...packet.payload.assignment, budget: 7 } };
  const tooMuch = signed(types.package, changed, env.keys.center.private);
  assert.throws(() => env.a.prepare(tooMuch), { code: 'CAPACITY' });
  env.a.prepare(packet);
  const changedAgain = { ...packet.payload, issued: packet.payload.issued + 1 };
  assert.throws(() => env.a.prepare(signed(types.package, changedAgain, env.keys.center.private)),
    { code: 'PACKAGE_CONFLICT' });
  assert.equal(env.a.status().latestPrepared, release);
});

test('database trust anchors and hash chain verify after reopening and detect modified records', (t) => {
  const env = farm(t);
  const release = begin(env);
  activate(env.center, release, env.a, env.b);
  const before = env.center.verify().audit;
  assert.ok(before.count > 5);
  const second = env.controller();
  assert.equal(second.verify().audit.head, before.head);
  const edgeDb = new DatabaseSync(env.path('edge-a'));
  try {
    edgeDb.exec("UPDATE events SET kind='changed' WHERE sequence=1");
    assert.throws(() => env.a.verify(), { code: 'AUDIT' });
  } finally {
    edgeDb.close();
  }
});

function cli(...args) {
  return spawnSync(process.execPath, ['--no-warnings', 'bin/fieldnet.js', ...args], { encoding: 'utf8' });
}

test('command line generates private key files and opens a real node scoped to a controller', (t) => {
  const env = farm(t);
  const privateFile = join(env.directory, 'cli-key.json');
  const key = cli('keygen', privateFile);
  assert.equal(key.status, 0, key.stderr);
  assert.equal(JSON.parse(key.stdout).private, undefined);
  assert.equal(statSync(privateFile).mode & 0o777, 0o600);
  assert.equal(cli('keygen', privateFile).status, 1);
  const cfg = join(env.directory, 'cli-config.json');
  const path = join(env.directory, 'cli.sqlite');
  writeFileSync(cfg, JSON.stringify({ node: 'new-edge', zone: 'field', budget: 5, controller: keypair().public }));
  const args = ['edge', path, cfg, privateFile, 'status'];
  const status = cli(...args);
  assert.equal(status.status, 0, status.stderr);
  assert.equal(JSON.parse(status.stdout).node, 'new-edge');
  assert.equal(JSON.parse(status.stdout).usable, false);
  assert.equal(statSync(path).mode & 0o777, 0o600);
  chmodSync(privateFile, 0o644);
  const rejected = cli(...args);
  assert.equal(rejected.status, 1);
  assert.equal(JSON.parse(rejected.stderr).code, 'KEY');
});

test('expiry inspection pinpoints blocked nodes and known active versions without claiming their live usability', (t) => {
  const env = farm(t);
  const one = begin(env);
  const permits = approveActivation(env.center, one, env.a, env.b);
  env.center.receive(env.a.activate(permits[0]));
  let view = env.center.progress();
  assert.equal(view.ongoing.status, 'activating');
  assert.equal(view.nodes[0].confirmedVersion, one);
  assert.equal(view.nodes[0].confirmedWithinWindow, true);
  assert.equal(view.nodes[1].pending.phase, 'authorized');
  assert.equal(view.nodes[1].pending.needsExpiryEvidence, false);
  env.advance(5000);
  view = env.center.progress();
  assert.equal(view.nodes[0].confirmedWithinWindow, false);
  assert.equal(view.nodes[1].pending.needsExpiryEvidence, true);
  env.center.reconcile(env.b.expiryEvidence({ release: one }));
  assert.equal(env.center.progress().ongoing, null);
  const evidence = env.center.evidence({ node: 'edge-b' })[0];
  assert.equal(evidence.status, 'expired');
  assert.equal(evidence.active, null);
  assert.equal(evidence.recovery.payload.current, 0);
  assert.equal(env.center.verify().installed[0].version, one);
});

test('a batch records real decisions atomically and supports version-scoped query and counts', (t) => {
  const env = farm(t);
  const one = begin(env);
  activate(env.center, one, env.a, env.b);
  const flowBatch = [tuple, { ...tuple, port: 22 }, { ...tuple, destination: '10.80.20.14' }];
  assert.deepEqual(env.a.observeBatch(flowBatch).map(({ decision }) => decision.effect), ['allow', 'deny', 'deny']);
  assert.equal(env.a.observations({ version: one, effect: 'deny' }).length, 2);
  const before = env.a.verify().audit.count;
  assert.throws(() => env.a.observeBatch([tuple, { ...tuple, port: 0 }]), { code: 'INPUT' });
  assert.equal(env.a.observations({ version: one }).length, 3);
  assert.equal(env.a.verify().audit.count, before);
  env.advance(5000);
  env.a.observe(tuple);
  assert.deepEqual(env.a.counts({ version: one, start: NOW, end: NOW + 5000 }).map((r) => r.reason),
    ['RULE', 'DEFAULT_DENY', 'OUTSIDE_ZONE']);
  assert.equal(env.a.counts({ version: one, start: NOW + 5000 }).at(0).reason, 'EXPIRED');
});

test('full center inspection verifies asymmetric expiry history through later versions', (t) => {
  const env = farm(t);
  const first = begin(env);
  const tokens = approveActivation(env.center, first, env.a, env.b);
  const withheld = env.a.activate(tokens[0]);
  env.advance(5000);
  env.center.reconcile(env.a.expiryEvidence({ release: first }));
  env.center.reconcile(env.b.expiryEvidence({ release: first }));
  const second = begin(env, draft({ description: '证据恢复验证' }));
  activate(env.center, second, env.a, env.b);
  env.center.receive(withheld);
  const verified = env.center.verify();
  assert.equal(verified.releases, 2);
  assert.equal(verified.targets, 4);
  assert.deepEqual(verified.installed.map((item) => item.version), [second, second]);
});

test('changed signed vote storage is detected both before release and by full inspection', (t) => {
  const env = farm(t);
  const d = env.center.propose(draft());
  const opsVote = signed(types.approval, {
    draft: d.digest, reviewer: 'ops', decision: 'approve', note: '运行通过', time: env.clock(),
  }, env.keys.ops.private);
  env.center.vote(opsVote);
  const raw = new DatabaseSync(env.path('center'));
  try {
    const altered = { ...opsVote, payload: { ...opsVote.payload, note: '未经签名改写' } };
    raw.prepare('UPDATE votes SET signed_vote=? WHERE reviewer=?').run(JSON.stringify(altered), 'ops');
    assert.throws(() => env.center.begin({ draft: d.digest }), { code: 'SIGNATURE' });
    assert.throws(() => env.center.verify(), { code: 'SIGNATURE' });
    assert.deepEqual(env.center.history(), []);
  } finally {
    raw.close();
  }
});
