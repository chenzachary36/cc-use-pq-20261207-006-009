import { flow, subnet } from '../planner/net.js';
import { zoneAt } from '../planner/inventory.js';
import { matchRules } from '../planner/policy.js';
import { checkPackage, checkPermit, checkReceipt, receipt, recoveryType, skew } from '../rollout/messages.js';
import { digest, identity, label, name, need, number, object, publicKey, signed } from '../shared/values.js';
import { Store, json, outcome, parse, record } from '../shared/store.js';
import { observationCounts, readObservations, recordObservations } from './observations.js';

const schema = `
CREATE TABLE IF NOT EXISTS accepted (
  version INTEGER PRIMARY KEY, base INTEGER NOT NULL, document TEXT NOT NULL, package_hash TEXT NOT NULL,
  expires INTEGER NOT NULL, prepared TEXT NOT NULL, permit TEXT, active_receipt TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS edge_state (
  id INTEGER PRIMARY KEY CHECK(id=1), active INTEGER NOT NULL DEFAULT 0,
  high INTEGER NOT NULL DEFAULT 0, isolated INTEGER NOT NULL DEFAULT 0, reason TEXT
) STRICT;
INSERT OR IGNORE INTO edge_state(id) VALUES (1);
CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY, time INTEGER NOT NULL, version INTEGER NOT NULL,
  flow TEXT NOT NULL, decision TEXT NOT NULL
) STRICT;
`;

export class Edge {
  constructor(path, config, keys, { clock = Date.now } = {}) {
    object(config, ['node', 'zone', 'controller', 'budget']);
    this.node = name(config.node);
    this.zone = name(config.zone);
    publicKey(config.controller);
    this.controller = config.controller;
    this.budget = number(config.budget, 1, 600);
    this.keys = identity(keys);
    need(this.controller !== this.keys.public, 'KEY', '网关与中心不可共用签名钥');
    this.clock = clock;
    this.store = new Store(path, { role: 'edge', config, key: keys.public }, schema);
  }

  close() {
    this.store.close();
  }

  state() {
    return this.store.one('SELECT active,high,isolated,reason FROM edge_state WHERE id=1');
  }

  packet(release) {
    return record(this.store.one('SELECT * FROM accepted WHERE version=?', number(release, 1)), '节点没有该策略包');
  }

  prepare(value) {
    const data = checkPackage(value, this.controller, this.node);
    need(data.assignment.zone === this.zone && data.assignment.budget <= this.budget,
      'CAPACITY', '本地分区或容量与策略不符');
    const now = this.clock();
    return this.store.write('stage', now, () => {
      const hash = digest(value);
      const previous = this.store.one('SELECT * FROM accepted WHERE version=?', data.release);
      if (previous) {
        need(previous.package_hash === hash, 'PACKAGE_CONFLICT', '同一版本策略包摘要冲突');
        return outcome(parse(previous.prepared), { release: data.release, replay: true });
      }
      const state = this.state();
      need(!state.isolated, 'ISOLATED', '节点隔离时不能准备新策略');
      need(data.release > state.high && data.base === state.active, 'STALE', '策略基线或序号不符');
      need(data.issued <= now + skew && now < data.expires, 'CLOCK', '策略不在有效窗口');
      const prepared = receipt(value, 'prepared', false, this.keys.private, now);
      this.store.run('INSERT INTO accepted VALUES (?,?,?,?,?,?,NULL,NULL)',
        data.release, data.base, json(value), hash, data.expires, json(prepared));
      this.store.run('UPDATE edge_state SET high=? WHERE id=1', data.release);
      return outcome(prepared, { release: data.release, digest: hash });
    });
  }

  activate(value) {
    const permit = checkPermit(value, this.controller, this.node);
    const now = this.clock();
    return this.store.write('activate', now, () => {
      const stored = this.packet(permit.release);
      const state = this.state();
      need(stored.package_hash === permit.packageHash && stored.base === permit.base && stored.expires === permit.expires,
        'PERMIT', '激活凭证与准备策略不符');
      if (stored.active_receipt) {
        need(stored.permit === json(value), 'PERMIT', '已激活记录凭证不同');
        return outcome(parse(stored.active_receipt), { release: permit.release, replay: true });
      }
      need(!state.isolated, 'ISOLATED', '隔离节点不能启用策略');
      need(state.active === permit.base && state.high === permit.release, 'STALE', '当前基线已经变化');
      need(permit.issued <= now + skew && now < permit.expires, 'CLOCK', '激活凭证不在有效窗口');
      const packet = parse(stored.document);
      need(digest(packet) === stored.package_hash, 'INTEGRITY', '已准备策略完整性异常');
      const active = receipt(packet, 'active', false, this.keys.private, now);
      this.store.run('UPDATE accepted SET permit=?,active_receipt=? WHERE version=?',
        json(value), json(active), permit.release);
      this.store.run('UPDATE edge_state SET active=? WHERE id=1', permit.release);
      return outcome(active, { release: permit.release, package: stored.package_hash });
    });
  }

  expiryEvidence(input) {
    object(input, ['release']);
    const now = this.clock();
    return this.store.write('expiry-evidence', now, () => {
      const stored = this.packet(input.release);
      const state = this.state();
      need(now >= stored.expires && [stored.base, stored.version].includes(state.active), 'STATE',
        '尚无该版本的当前到期观察');
      const payload = {
        node: this.node, release: stored.version, packageHash: stored.package_hash,
        current: state.active, time: now,
      };
      return outcome(signed(recoveryType, payload, this.keys.private), payload);
    });
  }

  isolation(input) {
    object(input, ['isolated', 'reason']);
    need(typeof input.isolated === 'boolean', 'INPUT', '隔离标志必须为布尔值');
    label(input.reason, 250);
    const now = this.clock();
    return this.store.write('edge-isolation', now, () => {
      this.store.run('UPDATE edge_state SET isolated=?,reason=? WHERE id=1',
        Number(input.isolated), input.reason);
      return outcome(this.status(now));
    });
  }

  status(now = this.clock()) {
    number(now);
    const state = this.state();
    const active = state.active ? this.packet(state.active) : null;
    return {
      node: this.node,
      zone: this.zone,
      active: state.active,
      latestPrepared: state.high,
      isolated: Boolean(state.isolated),
      reason: state.reason,
      expires: active?.expires ?? null,
      usable: Boolean(active && !state.isolated && now < active.expires),
    };
  }

  sealedAssignment(version) {
    const stored = this.packet(version);
    const packet = parse(stored.document);
    need(digest(packet) === stored.package_hash && stored.active_receipt, 'INTEGRITY', '活动策略材料不完整');
    const assignment = checkPackage(packet, this.controller, this.node).assignment;
    const segments = assignment.zones.map((item) => ({ id: item.id, range: subnet(item.cidr) }));
    return { assignment, segments };
  }

  evaluate(input, now) {
    const tuple = flow(input);
    const state = this.status(now);
    if (state.isolated || !state.usable) {
      const reason = state.isolated ? 'ISOLATED' : state.active ? 'EXPIRED' : 'NO_POLICY';
      return { effect: 'deny', reason, version: state.active };
    }
    const { assignment, segments } = this.sealedAssignment(state.active);
    const from = zoneAt(segments, tuple.source);
    const to = zoneAt(segments, tuple.destination);
    if (!from || !to || from === to || ![from, to].includes(this.zone)) {
      return { effect: 'deny', reason: 'OUTSIDE_ZONE', version: state.active, from, to };
    }
    const result = matchRules(assignment.rules, { from, to, protocol: tuple.protocol }, tuple.port);
    return { ...result, reason: result.rule ? 'RULE' : 'DEFAULT_DENY', version: state.active, from, to };
  }

  observe(input) {
    const now = this.clock();
    return this.store.write('flow-observed', now, () => {
      const decision = this.evaluate(input, now);
      this.store.run('INSERT INTO observations(time,version,flow,decision) VALUES (?,?,?,?)',
        now, decision.version, json(input), json(decision));
      return outcome(decision, { version: decision.version, decision, flow: digest(input) });
    });
  }

  observeBatch(inputs) {
    const now = this.clock();
    return this.store.write('flow-batch-observed', now,
      () => recordObservations(this.store, inputs, (input) => this.evaluate(input, now), now));
  }

  observations(query = {}) {
    return readObservations(this.store, query);
  }

  counts(query = {}) {
    return observationCounts(this.store, query);
  }

  verify() {
    return this.store.atomic(true, () => {
      const audit = this.store.verifyAudit();
      const state = this.state();
      const rows = this.store.all('SELECT * FROM accepted ORDER BY version');
      let active = 0;
      for (const row of rows) {
        const packet = parse(row.document);
        const data = checkPackage(packet, this.controller, this.node);
        const prepared = checkReceipt(parse(row.prepared), this.keys.public, this.node);
        need(data.release === row.version && data.base === row.base && data.expires === row.expires
          && digest(packet) === row.package_hash && prepared.phase === 'prepared'
          && prepared.packageHash === row.package_hash, 'INTEGRITY', '准备证据和策略内容不一致');
        if (row.active_receipt) {
          const permit = checkPermit(parse(row.permit), this.controller, this.node);
          const activated = checkReceipt(parse(row.active_receipt), this.keys.public, this.node);
          need(permit.packageHash === row.package_hash && activated.packageHash === row.package_hash
            && activated.phase === 'active' && row.base === active, 'INTEGRITY', '活动策略的许可或基线不符');
          active = row.version;
        }
      }
      need(active === state.active && (rows.at(-1)?.version ?? 0) === state.high,
        'INTEGRITY', '节点活动或准备版本不一致');
      return { node: this.node, active, prepared: rows.length, audit };
    });
  }
}
