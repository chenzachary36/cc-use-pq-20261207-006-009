import { array, digest, label, name, need, number, object, unique } from '../shared/values.js';
import { contains, overlap, ports, protocol } from './net.js';
import { byId, requireZones } from './inventory.js';

function linkMatch(a, b) {
  return a.from === b.from && a.to === b.to && a.protocol === b.protocol;
}

export function matchRules(rules, tuple, port) {
  const candidates = rules.filter((rule) => linkMatch(rule, tuple) && contains(rule.ports, port));
  const hit = candidates.find((rule) => rule.effect === 'deny') ?? candidates[0];
  return hit ? { effect: hit.effect, rule: hit.id } : { effect: 'deny', rule: null };
}

function normalizeRule(zones, rule) {
  object(rule, ['id', 'from', 'to', 'protocol', 'ports', 'effect', 'reason']);
  requireZones(zones, rule);
  need(['deny', 'allow'].includes(rule.effect), 'INPUT', '策略动作必须为 allow 或 deny');
  return {
    ...rule,
    id: name(rule.id),
    reason: label(rule.reason),
    protocol: protocol(rule.protocol),
    ports: ports(rule.ports),
  };
}

export function compile(inventory, input) {
  object(input, ['description', 'ttlMs', 'rules']);
  const description = label(input.description, 300);
  const ttlMs = number(input.ttlMs, 1000, 7 * 24 * 3600 * 1000);
  const zones = new Map(inventory.zones.map((zone) => [zone.id, zone]));
  const rules = unique(array(input.rules, 0, 600).map((rule) => normalizeRule(zones, rule)), (rule) => rule.id)
    .sort(byId);
  const issues = [];
  for (const allow of rules.filter((rule) => rule.effect === 'allow')) {
    for (const guard of inventory.guards) {
      if (linkMatch(allow, guard) && overlap(allow.ports, guard.ports)) {
        issues.push({ code: 'GUARD_OVERLAP', rule: allow.id, guard: guard.id });
      }
    }
  }
  const observations = inventory.probes.map((probe) => {
    const actual = matchRules(rules, probe, probe.port);
    if (actual.effect !== probe.expect) {
      issues.push({ code: 'PROBE_MISMATCH', probe: probe.id, expected: probe.expect, actual: actual.effect });
    }
    return { id: probe.id, expected: probe.expect, actual: actual.effect, rule: actual.rule };
  });
  const assignments = Object.fromEntries(inventory.nodes.map((node) => {
    const relevant = rules.filter((rule) => rule.from === node.zone || rule.to === node.zone);
    if (relevant.length > node.budget) {
      issues.push({ code: 'RULE_BUDGET', node: node.id, required: relevant.length, budget: node.budget });
    }
    return [node.id, {
      zone: node.zone,
      zones: inventory.zones.map(({ id, cidr }) => ({ id, cidr })),
      budget: node.budget,
      rules: relevant,
    }];
  }));
  const canonicalDraft = { description, ttlMs, rules, topology: digest(inventory), assignments, observations, issues };
  return { ...canonicalDraft, digest: digest(canonicalDraft) };
}

function compareRules(oldRules, currentRules) {
  const old = new Map(oldRules.map((rule) => [rule.id, rule]));
  const updated = new Map(currentRules.map((rule) => [rule.id, rule]));
  const added = [];
  const removed = [];
  const modified = [];
  for (const [id, rule] of updated) {
    if (!old.has(id)) {
      added.push(id);
    } else if (digest(rule) !== digest(old.get(id))) {
      modified.push(id);
    }
  }
  for (const id of old.keys()) {
    if (!updated.has(id)) {
      removed.push(id);
    }
  }
  return { added, removed, modified };
}

export function differences(previous, candidate) {
  const nodes = [...new Set([...Object.keys(previous?.assignments ?? {}), ...Object.keys(candidate.assignments)])].sort();
  return {
    ...compareRules(previous?.rules ?? [], candidate.rules),
    nodes: nodes.map((node) => {
      const from = previous?.assignments[node]?.rules ?? [];
      const to = candidate.assignments[node]?.rules ?? [];
      return { node, from: from.length, to: to.length, ...compareRules(from, to) };
    }),
  };
}
