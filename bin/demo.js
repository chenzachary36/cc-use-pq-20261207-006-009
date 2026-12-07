import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Controller } from '../rollout/center.js';
import { Edge } from '../gateway/receiver.js';
import { keypair } from '../shared/values.js';
import { signApproval } from '../rollout/messages.js';

function farm(dir) {
  let now = 1_800_000_000_000;
  const clock = () => now;
  const centerKeys = keypair();
  const orchardKeys = keypair();
  const officeKeys = keypair();
  const ops = keypair();
  const safety = keypair();
  const orchard = { node: 'orchard', zone: 'valves', budget: 6, controller: centerKeys.public };
  const office = { ...orchard, node: 'office', zone: 'support' };
  const lane = { from: 'support', to: 'valves', protocol: 'tcp' };
  const config = {
    cluster: 'demo-farm',
    inventory: {
      zones: [{ id: 'valves', cidr: '10.8.10.0/24' }, { id: 'support', cidr: '10.8.20.0/24' }],
      nodes: [
        { id: orchard.node, zone: orchard.zone, budget: orchard.budget, key: orchardKeys.public },
        { id: office.node, zone: office.zone, budget: office.budget, key: officeKeys.public },
      ],
      guards: [{ id: 'no-admin', ...lane, ports: { start: 22, end: 22 } }],
      probes: [{ id: 'irrigation-status', ...lane, port: 7443, expect: 'allow' },
        { id: 'admin-blocked', ...lane, port: 22, expect: 'deny' }],
    },
    reviewers: [
      { id: 'operator', role: 'operations', key: ops.public },
      { id: 'reviewer', role: 'security', key: safety.public },
    ],
  };
  const center = new Controller(join(dir, 'center.sqlite'), config, centerKeys, { clock });
  const officeEdge = new Edge(join(dir, 'office.sqlite'), office, officeKeys, { clock });
  const openOrchard = () => new Edge(join(dir, 'orchard.sqlite'), orchard, orchardKeys, { clock });
  let edge = openOrchard();
  try {
    const input = { description: '演示分区连接', ttlMs: 2000,
      rules: [{ id: 'status-port', ...lane, ports: { start: 7443, end: 7443 },
        effect: 'allow', reason: '查看虚构阀组状态' }] };
    const blocked = center.propose({ ...input, rules: [...input.rules, {
      ...input.rules[0], id: 'wrong-port', ports: { start: 22, end: 22 },
    }] });
    assert.ok(blocked.issues.some((entry) => entry.code === 'GUARD_OVERLAP'));
    const draft = center.propose(input);
    const impact = center.impacts({ draft: draft.digest });
    for (const [reviewer, key] of [['operator', ops], ['reviewer', safety]]) {
      center.vote(signApproval({ draft: draft.digest, reviewer, time: now, decision: 'approve', note: '演示复核' }, key.private));
    }
    const release = center.begin({ draft: draft.digest }).version;
    const tuple = { source: '10.8.20.31', destination: '10.8.10.40', protocol: 'tcp', port: 7443 };
    const before = edge.observe(tuple);
    assert.equal(before.reason, 'NO_POLICY');
    for (const node of [edge, officeEdge]) {
      center.receive(node.prepare(center.packageFor({ release, node: node.node })));
    }
    const authorized = center.authorize({ release });
    for (const permit of authorized.permits) {
      const node = permit.payload.node === edge.node ? edge : officeEdge;
      center.receive(node.activate(permit));
    }
    edge.close();
    edge = null;
    edge = openOrchard();
    assert.equal(center.releaseInfo(release).status, 'done');
    const permitted = edge.observe(tuple);
    assert.equal(permitted.effect, 'allow');
    assert.equal(edge.observe({ ...tuple, port: 22 }).effect, 'deny');
    edge.isolation({ isolated: true, reason: '演示现场隔离' });
    assert.equal(edge.observe(tuple).reason, 'ISOLATED');
    edge.isolation({ isolated: false, reason: '本地检查完毕' });
    now += 2000;
    const expired = edge.observe(tuple);
    assert.equal(expired.reason, 'EXPIRED');
    return { blocked: blocked.issues, impact, release: center.releaseInfo(release), before, permitted,
      expired, center: center.verify(), edge: edge.verify() };
  } finally {
    edge?.close();
    officeEdge.close();
    center.close();
  }
}

const directory = mkdtempSync(join(tmpdir(), 'fieldnet-demo-'));
try {
  console.log(JSON.stringify(farm(directory), null, 2));
} finally {
  rmSync(directory, { force: true, recursive: true });
}
