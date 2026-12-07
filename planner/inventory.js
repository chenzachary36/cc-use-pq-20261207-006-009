import { array, name, need, number, object, publicKey, unique } from '../shared/values.js';
import { contains, overlap, ports, protocol, subnet } from './net.js';

export function topology(input) {
  object(input, ['zones', 'nodes', 'guards', 'probes']);
  const zones = unique(array(input.zones, 2, 80).map((zone) => {
    object(zone, ['id', 'cidr']);
    return { id: name(zone.id), cidr: zone.cidr, range: subnet(zone.cidr) };
  }), (zone) => zone.id);
  for (const [i, a] of zones.entries()) {
    for (const b of zones.slice(i + 1)) {
      need(!overlap(a.range, b.range), 'TOPOLOGY', '网段不能重叠 ' + a.id + ' / ' + b.id);
    }
  }
  const zoneMap = new Map(zones.map((zone) => [zone.id, zone]));
  const nodes = unique(array(input.nodes, 1, 100).map((node) => {
    object(node, ['id', 'zone', 'key', 'budget']);
    name(node.id);
    name(node.zone);
    need(zoneMap.has(node.zone), 'TOPOLOGY', '网关所属分区不存在');
    publicKey(node.key);
    number(node.budget, 1, 600);
    return { ...node };
  }), (node) => node.id);
  unique(nodes, (node) => node.key);
  const guards = unique(array(input.guards, 0, 100).map((guard) => {
    object(guard, ['id', 'from', 'to', 'protocol', 'ports']);
    requireZones(zoneMap, guard);
    return { ...guard, id: name(guard.id), protocol: protocol(guard.protocol), ports: ports(guard.ports) };
  }), (guard) => guard.id);
  const probes = unique(array(input.probes, 1, 100).map((probe) => {
    object(probe, ['id', 'from', 'to', 'protocol', 'port', 'expect']);
    requireZones(zoneMap, probe);
    need(probe.expect === 'allow' || probe.expect === 'deny', 'INPUT', '探针预期必须为 allow 或 deny');
    return { ...probe, id: name(probe.id), protocol: protocol(probe.protocol), port: number(probe.port, 1, 65_535) };
  }), (probe) => probe.id);
  return {
    zones: zones.sort(byId),
    nodes: nodes.sort(byId),
    guards: guards.sort(byId),
    probes: probes.sort(byId),
  };
}

export function byId(a, b) {
  return a.id.localeCompare(b.id, 'en');
}

export function requireZones(zones, value) {
  need(zones.has(name(value.from)) && zones.has(name(value.to)) && value.from !== value.to,
    'TOPOLOGY', '策略必须引用两个不同的已登记分区');
}

export function zoneAt(zones, point) {
  return zones.find((zone) => contains(zone.range, point))?.id ?? null;
}
