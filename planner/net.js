import { need, number, object } from '../shared/values.js';

export function address(value) {
  need(typeof value === 'string', 'INPUT', '需要 IPv4 地址');
  const parts = value.split('.');
  need(parts.length === 4 && parts.every((part) => /^(0|[1-9]\d{0,2})$/u.test(part) && Number(part) <= 255),
    'INPUT', 'IPv4 地址格式无效');
  return parts.reduce((result, octet) => result * 256 + Number(octet), 0);
}

export function subnet(value) {
  need(typeof value === 'string', 'INPUT', '需要 IPv4 CIDR');
  const parts = value.split('/');
  need(parts.length === 2 && /^(0|[1-9]\d?)$/u.test(parts[1]), 'INPUT', 'CIDR 格式无效');
  const start = address(parts[0]);
  const prefix = number(Number(parts[1]), 1, 32);
  const size = 2 ** (32 - prefix);
  need(start % size === 0, 'INPUT', 'CIDR 使用了主机地址');
  return { start, stop: start + size - 1, prefix };
}

export function contains(range, point) {
  return range.start <= point && point <= range.stop;
}

export function overlap(a, b) {
  return a.start <= b.stop && b.start <= a.stop;
}

export function protocol(value) {
  need(value === 'tcp' || value === 'udp', 'INPUT', '协议必须为 tcp 或 udp');
  return value;
}

export function ports(value) {
  object(value, ['start', 'end']);
  number(value.start, 1, 65_535);
  number(value.end, value.start, 65_535);
  return { start: value.start, stop: value.end };
}

export function flow(input) {
  object(input, ['source', 'destination', 'protocol', 'port']);
  return {
    source: address(input.source),
    destination: address(input.destination),
    protocol: protocol(input.protocol),
    port: number(input.port, 1, 65_535),
  };
}
