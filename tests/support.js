import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { Controller } from '../rollout/center.js';
import { Edge } from '../gateway/receiver.js';
import { keypair } from '../shared/values.js';
import { signApproval } from '../rollout/messages.js';

export const NOW = 1_800_000_300_000;
export const lane = { from: 'staff', to: 'field', protocol: 'tcp' };
export const tuple = { source: '10.4.2.12', destination: '10.4.1.22', protocol: 'tcp', port: 8443 };

export function rule(id, start, end, over = {}) {
  return { id, ...lane, effect: 'allow', ports: { start, end }, reason: '合成巡检范围', ...over };
}

export function draft(over = {}) {
  return { description: '合成策略', ttlMs: 5000, rules: [rule('status-port', 8443, 8443)], ...over };
}

export function farm(t, customize = () => {}) {
  const directory = mkdtempSync(join(tmpdir(), 'field-policy-test-'));
  const keys = Object.fromEntries(['center', 'edge-a', 'edge-b', 'ops', 'security'].map((item) => [item, keypair()]));
  const nodes = [
    { id: 'edge-a', zone: 'field', key: keys['edge-a'].public, budget: 6 },
    { id: 'edge-b', zone: 'staff', key: keys['edge-b'].public, budget: 6 },
  ];
  const config = {
    cluster: 'coop',
    inventory: {
      zones: [
        { id: 'field', cidr: '10.4.1.0/24' }, { id: 'staff', cidr: '10.4.2.0/24' },
        { id: 'guest', cidr: '10.4.3.0/24' },
      ],
      nodes,
      guards: [{ id: 'ssh-isolated', ...lane, ports: { start: 22, end: 23 } }],
      probes: [{ id: 'status-ok', ...lane, port: 8443, expect: 'allow' },
        { id: 'ssh-deny', ...lane, port: 22, expect: 'deny' }],
    },
    reviewers: [
      { id: 'ops', role: 'operations', key: keys.ops.public },
      { id: 'security', role: 'security', key: keys.security.public },
    ],
  };
  customize(config);
  let now = NOW;
  const clock = () => now;
  const open = new Set();
  const attach = (instance) => {
    open.add(instance);
    return instance;
  };
  const path = (id) => join(directory, id + '.sqlite');
  const edgeConfig = (id) => {
    const item = config.inventory.nodes.find((node) => node.id === id);
    return { node: id, zone: item.zone, budget: item.budget, controller: keys.center.public };
  };
  const controller = (localClock = clock) => attach(new Controller(path('center'), config, keys.center, { clock: localClock }));
  const edge = (id, localClock = clock) => attach(new Edge(path(id), edgeConfig(id), keys[id], { clock: localClock }));
  const close = (handle) => {
    open.delete(handle);
    handle.close();
  };
  t.after(() => {
    for (const handle of open) {
      handle.close();
    }
    rmSync(directory, { recursive: true, force: true });
  });
  return { directory, path, edgeConfig, keys, config, clock, controller, edge, close,
    advance: (delta) => { now += delta; }, center: controller(), a: edge('edge-a'), b: edge('edge-b') };
}

export function approve(env, fingerprint, reviewer, changes = {}) {
  return signApproval({
    draft: fingerprint, reviewer, decision: 'approve', note: '停机窗口审核', time: env.clock(), ...changes,
  }, env.keys[reviewer].private);
}

export function begin(env, candidate = draft()) {
  const proposal = env.center.propose(candidate);
  for (const reviewer of ['ops', 'security']) {
    env.center.vote(approve(env, proposal.digest, reviewer));
  }
  return env.center.begin({ draft: proposal.digest }).version;
}

export function stage(center, node, release) {
  const packet = center.packageFor({ release, node: node.node });
  return center.receive(node.prepare(packet));
}

export function approveActivation(center, release, ...nodes) {
  for (const node of nodes) {
    stage(center, node, release);
  }
  return center.authorize({ release }).permits;
}

export function activate(center, release, ...nodes) {
  const permits = approveActivation(center, release, ...nodes);
  for (const token of permits) {
    center.receive(nodes.find((node) => node.node === token.payload.node).activate(token));
  }
}
