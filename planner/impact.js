import { matchRules } from './policy.js';

function index(rules) {
  const groups = new Map();
  for (const rule of rules) {
    const key = [rule.from, rule.to, rule.protocol].join('/');
    if (!groups.has(key)) {
      groups.set(key, []);
    }
    groups.get(key).push(rule);
  }
  return groups;
}

function boundaries(before, after) {
  const points = new Set();
  for (const rule of [...before, ...after]) {
    points.add(rule.ports.start);
    points.add(rule.ports.stop + 1);
  }
  return [...points].sort((a, b) => a - b);
}

function ranges(group, before, after) {
  const [from, to, protocol] = group.split('/');
  const tuple = { from, to, protocol };
  const ports = boundaries(before, after);
  const result = [];
  for (let i = 0; i < ports.length - 1; i++) {
    const start = ports[i];
    const stop = ports[i + 1] - 1;
    const old = matchRules(before, tuple, start).effect;
    const next = matchRules(after, tuple, start).effect;
    if (old === next) {
      continue;
    }
    const previous = result.at(-1);
    if (previous && previous.stop + 1 === start && previous.before === old && previous.after === next) {
      previous.stop = stop;
    } else {
      result.push({ ...tuple, start, stop, before: old, after: next });
    }
  }
  return result;
}

export function effectiveChanges(oldRules, newRules) {
  const before = index(oldRules);
  const after = index(newRules);
  const groups = [...new Set([...before.keys(), ...after.keys()])].sort();
  return groups.flatMap((group) => ranges(group, before.get(group) ?? [], after.get(group) ?? []));
}

export function summarizeImpact(node, installed, proposed, now) {
  // Installed packages remain the sequencing base after expiry, but no longer permit traffic.
  const base = installed?.payload.release ?? 0;
  const usable = Boolean(installed && installed.payload.expires > now);
  const previousRules = usable ? installed.payload.assignment.rules : [];
  const changes = effectiveChanges(previousRules, proposed.rules);
  return {
    node,
    base,
    usable,
    oldRuleCount: previousRules.length,
    newRuleCount: proposed.rules.length,
    newlyAllowedPorts: changes.reduce((sum, range) => sum + (range.after === 'allow' ? range.stop - range.start + 1 : 0), 0),
    newlyDeniedPorts: changes.reduce((sum, range) => sum + (range.after === 'deny' ? range.stop - range.start + 1 : 0), 0),
    changes,
  };
}
