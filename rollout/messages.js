import { array, checked, digest, hex, label, name, need, number, object, signed, unique } from '../shared/values.js';
import { overlap, protocol, subnet } from '../planner/net.js';

export const types = Object.freeze({
  approval: 'fieldnet-approval-v1',
  package: 'fieldnet-package-v1',
  permit: 'fieldnet-activation-v1',
  receipt: 'fieldnet-receipt-v1',
});
export const ttlLimit = 7 * 24 * 3600 * 1000;
export const skew = 60_000;

export function approval(payload) {
  object(payload, ['draft', 'reviewer', 'decision', 'note', 'time']);
  hex(payload.draft);
  name(payload.reviewer);
  need(['approve', 'reject'].includes(payload.decision), 'INPUT', '审批决定无效');
  label(payload.note);
  number(payload.time);
  return payload;
}

export function signApproval(payload, key) {
  return signed(types.approval, approval(payload), key);
}

function validateRules(assignment) {
  const segments = unique(array(assignment.zones, 2, 80).map((zone) => {
    object(zone, ['id', 'cidr']);
    return { id: name(zone.id), range: subnet(zone.cidr) };
  }), (zone) => zone.id);
  const zones = new Set(segments.map((zone) => zone.id));
  need(zones.has(name(assignment.zone)), 'ROUTE', '策略未包含节点分区');
  for (const [i, a] of segments.entries()) {
    need(!segments.slice(i + 1).some((b) => overlap(a.range, b.range)), 'ROUTE', '策略包含重叠地址');
  }
  number(assignment.budget, 1, 600);
  unique(array(assignment.rules, 0, assignment.budget).map((rule) => {
    object(rule, ['id', 'from', 'to', 'protocol', 'ports', 'effect', 'reason']);
    name(rule.id);
    need(zones.has(name(rule.from)) && zones.has(name(rule.to)) && rule.from !== rule.to
      && [rule.from, rule.to].includes(assignment.zone), 'ROUTE', '规则不属于目标分区');
    protocol(rule.protocol);
    object(rule.ports, ['start', 'stop']);
    number(rule.ports.start, 1, 65_535);
    number(rule.ports.stop, rule.ports.start, 65_535);
    need(['allow', 'deny'].includes(rule.effect), 'INPUT', '未知规则效果');
    label(rule.reason);
    return rule;
  }), (rule) => rule.id);
  return assignment;
}

export function checkPackage(value, key, node) {
  const payload = checked(value, types.package, key);
  object(payload, ['node', 'release', 'draft', 'base', 'issued', 'expires', 'assignment']);
  need(name(payload.node) === node, 'ROUTE', '策略包目标节点不符');
  number(payload.release, 1);
  hex(payload.draft);
  number(payload.base, 0, payload.release - 1);
  number(payload.issued);
  number(payload.expires, payload.issued + 1);
  need(payload.expires - payload.issued <= ttlLimit, 'INPUT', '策略包寿命过长');
  object(payload.assignment, ['zone', 'zones', 'rules', 'budget']);
  validateRules(payload.assignment);
  return payload;
}

export function checkPermit(value, key, node) {
  const payload = checked(value, types.permit, key);
  object(payload, ['release', 'node', 'packageHash', 'base', 'issued', 'expires']);
  need(name(payload.node) === node, 'ROUTE', '激活凭证目标节点不符');
  number(payload.release, 1);
  number(payload.base, 0, payload.release - 1);
  number(payload.issued);
  number(payload.expires, payload.issued + 1);
  hex(payload.packageHash);
  return payload;
}

export function checkReceipt(value, key, node) {
  const payload = checked(value, types.receipt, key);
  object(payload, ['node', 'release', 'packageHash', 'phase', 'old', 'time', 'isolated']);
  need(name(payload.node) === node, 'ROUTE', '回执节点不符');
  number(payload.release, 1);
  hex(payload.packageHash);
  need(['prepared', 'active'].includes(payload.phase), 'INPUT', '未知节点阶段');
  number(payload.old, 0, payload.release - 1);
  number(payload.time);
  need(typeof payload.isolated === 'boolean', 'INPUT', '回执缺少可信的隔离状态');
  return payload;
}

export function receipt(pkg, phase, isolated, nodeKey, now) {
  const { payload } = pkg;
  return signed(types.receipt, {
    node: payload.node,
    release: payload.release,
    packageHash: digest(pkg),
    phase,
    old: payload.base,
    time: now,
    isolated,
  }, nodeKey);
}

export const recoveryType = 'fieldnet-expiry-observation-v1';

export function checkRecovery(value, key, node) {
  const data = checked(value, recoveryType, key);
  object(data, ['node', 'release', 'packageHash', 'current', 'time']);
  need(name(data.node) === node, 'ROUTE', '恢复观察目标不符');
  number(data.release, 1);
  hex(data.packageHash);
  number(data.current, 0, data.release);
  number(data.time);
  return data;
}
