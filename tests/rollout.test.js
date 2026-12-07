import assert from 'node:assert/strict';
import test from 'node:test';
import { digest, signed } from '../shared/values.js';
import { types } from '../rollout/messages.js';
import { activate, approve, approveActivation, begin, draft, farm, rule, stage, tuple } from './support.js';

test('running and security decisions are independently required and bound to one draft', (t) => {
  const env = farm(t);
  const a = env.center.propose(draft());
  const b = env.center.propose(draft({ description: '另一份审批内容' }));
  env.center.vote(approve(env, a.digest, 'ops'));
  env.center.vote(approve(env, b.digest, 'security'));
  assert.throws(() => env.center.begin({ draft: a.digest }), { code: 'UNAPPROVED' });
  const vote = approve(env, a.digest, 'security');
  env.center.vote(vote);
  assert.deepEqual(env.center.vote(vote), { draft: a.digest, reviewer: 'security', role: 'security', decision: 'approve' });
  const altered = structuredClone(vote);
  altered.payload.note = '未经签署的改动';
  assert.throws(() => env.center.vote(altered), { code: 'SIGNATURE' });
  assert.throws(() => env.center.vote(approve(env, a.digest, 'security', { decision: 'reject' })), { code: 'VOTE_CONFLICT' });
  assert.equal(env.center.begin({ draft: a.digest }).status, 'preparing');
});

test('a signed rejection blocks an otherwise valid policy without creating a version', (t) => {
  const env = farm(t);
  const d = env.center.propose(draft());
  env.center.vote(approve(env, d.digest, 'security', { decision: 'reject' }));
  env.center.vote(approve(env, d.digest, 'ops'));
  assert.throws(() => env.center.begin({ draft: d.digest }), { code: 'REJECTED' });
  assert.deepEqual(env.center.history(), []);
});

test('real gateway receipts and activation are needed beyond signed policy delivery', (t) => {
  const env = farm(t);
  const version = begin(env);
  const { a, b, center } = env;
  const packet = center.packageFor({ release: version, node: a.node });
  assert.throws(() => b.prepare(packet), { code: 'ROUTE' });
  const forged = structuredClone(packet);
  forged.payload.assignment.rules[0].effect = 'deny';
  assert.throws(() => a.prepare(forged), { code: 'SIGNATURE' });
  const ra = a.prepare(packet);
  assert.equal(a.status().active, 0);
  assert.equal(a.observe(tuple).reason, 'NO_POLICY');
  assert.equal(center.receive(ra).targets[0].prepared, 1);
  assert.throws(() => center.authorize({ release: version }), { code: 'NOT_READY' });
  assert.equal(center.receive(a.prepare(packet)).status, 'preparing');
  stage(center, b, version);
  const permitted = center.authorize({ release: version });
  assert.equal(permitted.status, 'activating');
  assert.deepEqual(center.authorize({ release: version }).permits, permitted.permits);
  const activeA = a.activate(permitted.permits.find((m) => m.payload.node === a.node));
  assert.equal(center.receive(activeA).status, 'activating');
  assert.equal(a.observe(tuple).effect, 'allow');
  assert.equal(b.observe(tuple).reason, 'NO_POLICY');
  const activeB = b.activate(permitted.permits.find((m) => m.payload.node === b.node));
  assert.equal(center.receive(activeB).status, 'done');
  assert.equal(center.receive(activeA).status, 'done');
  assert.equal(center.verify().targets, 2);
  assert.equal(a.verify().active, version);
});

test('canceled preparation never provides an activation permit and later proposals can proceed', (t) => {
  const env = farm(t);
  const a = begin(env);
  stage(env.center, env.a, a);
  assert.equal(env.center.cancel({ release: a, reason: '撤销发布窗口' }).status, 'canceled');
  assert.throws(() => env.center.packageFor({ release: a, node: env.b.node }), { code: 'STATE' });
  assert.throws(() => env.center.authorize({ release: a }), { code: 'STATE' });
  const b = begin(env, draft({ description: '恢复后重新发布' }));
  assert.ok(b > a);
  activate(env.center, b, env.a, env.b);
  assert.equal(env.a.status().active, b);
});

test('replacement keeps old policy live until activation and duplicate historical permits never reactivate it', (t) => {
  const env = farm(t);
  const one = begin(env);
  const original = approveActivation(env.center, one, env.a, env.b);
  for (const [i, node] of [env.a, env.b].entries()) {
    env.center.receive(node.activate(original[i]));
  }
  const two = begin(env, draft({ description: '增加状态端口', rules: [rule('status-port', 8443, 8444)] }));
  stage(env.center, env.a, two);
  stage(env.center, env.b, two);
  assert.equal(env.a.observe({ ...tuple, port: 8444 }).effect, 'deny');
  const revised = env.center.authorize({ release: two });
  for (const [i, node] of [env.a, env.b].entries()) {
    env.center.receive(node.activate(revised.permits[i]));
  }
  assert.equal(env.a.observe({ ...tuple, port: 8444 }).effect, 'allow');
  const replay = env.a.activate(original[0]);
  assert.equal(replay.payload.release, one);
  assert.equal(env.a.status().active, two);
  assert.equal(env.center.receive(replay).status, 'done');
});

test('local isolation refuses activation after preparation and denies already allowed traffic', (t) => {
  const env = farm(t);
  const one = begin(env);
  activate(env.center, one, env.a, env.b);
  const two = begin(env, draft({ description: '后续策略' }));
  const permits = approveActivation(env.center, two, env.a, env.b);
  env.a.isolation({ isolated: true, reason: '本地安全处置' });
  assert.equal(env.a.observe(tuple).reason, 'ISOLATED');
  assert.equal(env.a.status().active, one);
  assert.throws(() => env.a.activate(permits[0]), { code: 'ISOLATED' });
  assert.throws(() => env.center.cancel({ release: two, reason: '凭证已出' }), { code: 'STATE' });
  env.a.isolation({ isolated: false, reason: '处置结束' });
  assert.equal(env.a.observe(tuple).effect, 'allow');
  assert.equal(env.center.receive(env.a.activate(permits[0])).status, 'activating');
});

test('receipt association does not accept a new outcome for a completed preparation', (t) => {
  const env = farm(t);
  const version = begin(env);
  const packet = env.center.packageFor({ release: version, node: env.a.node });
  const prepared = env.a.prepare(packet);
  env.center.receive(prepared);
  const bad = { ...prepared.payload, packageHash: 'a'.repeat(64) };
  assert.throws(() => env.center.receive(signed(types.receipt, bad, env.keys['edge-a'].private)), { code: 'RECEIPT' });
  const different = { ...prepared.payload, isolated: true };
  assert.throws(() => env.center.receive(signed(types.receipt, different, env.keys['edge-a'].private)),
    { code: 'RECEIPT_CONFLICT' });
  assert.equal(prepared.payload.packageHash, digest(packet));
});

test('review view distinguishes drafted findings, unsigned roles and both received decisions', (t) => {
  const env = farm(t);
  const d = env.center.propose(draft());
  const empty = env.center.reviewState({ draft: d.digest });
  assert.deepEqual(empty.reviewers.map((item) => item.decision), ['pending', 'pending']);
  assert.equal(empty.eligible, false);
  env.center.vote(approve(env, d.digest, 'ops'));
  assert.equal(env.center.reviewState({ draft: d.digest }).eligible, false);
  env.center.vote(approve(env, d.digest, 'security'));
  assert.equal(env.center.reviewState({ draft: d.digest }).eligible, true);
  const bad = env.center.propose(draft({ rules: [] }));
  assert.equal(env.center.reviewState({ draft: bad.digest }).issues[0].code, 'PROBE_MISMATCH');
  assert.equal(env.center.reviewState({ draft: bad.digest }).eligible, false);
});
