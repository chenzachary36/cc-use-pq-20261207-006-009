import { topology, byId } from '../planner/inventory.js';
import { compile, differences } from '../planner/policy.js';
import { summarizeImpact } from '../planner/impact.js';
import {
  array, checked, digest, hex, identity, label, name, need, number,
  object, publicKey, signed, unique,
} from '../shared/values.js';
import { Store, json, outcome, parse, record } from '../shared/store.js';
import { approval, checkReceipt, checkRecovery, skew, types } from './messages.js';
import { inspectController, nodeEvidence, rolloutView } from './inspection.js';

const schema = `
CREATE TABLE IF NOT EXISTS drafts (
  digest TEXT PRIMARY KEY, document TEXT NOT NULL, created INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS votes (
  draft TEXT NOT NULL REFERENCES drafts(digest), reviewer TEXT NOT NULL, decision TEXT NOT NULL,
  signed_vote TEXT NOT NULL, PRIMARY KEY(draft,reviewer)
) STRICT;
CREATE TABLE IF NOT EXISTS releases (
  version INTEGER PRIMARY KEY, draft TEXT NOT NULL REFERENCES drafts(digest), opened INTEGER NOT NULL,
  expires INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('preparing','activating','done','canceled','expired')),
  closed INTEGER, reason TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS targets (
  version INTEGER NOT NULL REFERENCES releases(version), node TEXT NOT NULL, base INTEGER NOT NULL,
  packet TEXT NOT NULL, packet_hash TEXT NOT NULL, prepared TEXT, permit TEXT, active TEXT, recovery TEXT,
  PRIMARY KEY(version,node)
) STRICT;
CREATE INDEX IF NOT EXISTS node_versions ON targets(node,version);
CREATE TABLE IF NOT EXISTS live (
  node TEXT PRIMARY KEY, version INTEGER NOT NULL REFERENCES releases(version)
) STRICT;
`;

function configuration(input) {
  object(input, ['cluster', 'inventory', 'reviewers']);
  const inventory = topology(input.inventory);
  const reviewers = unique(array(input.reviewers, 2, 20).map((entry) => {
    object(entry, ['id', 'role', 'key']);
    name(entry.id);
    need(['operations', 'security'].includes(entry.role), 'INPUT', '审批人职责无效');
    publicKey(entry.key);
    return { ...entry };
  }), (entry) => entry.id).sort(byId);
  const keys = [...reviewers.map((entry) => entry.key), ...inventory.nodes.map((entry) => entry.key)];
  need(new Set(keys).size === keys.length, 'KEY', '独立节点与审批人不能共用公钥');
  need(reviewers.some((entry) => entry.role === 'operations') && reviewers.some((entry) => entry.role === 'security'),
    'INPUT', '需要两种独立审批职责');
  return { cluster: name(input.cluster), inventory, reviewers };
}

export class Controller {
  constructor(path, config, keys, { clock = Date.now } = {}) {
    this.settings = configuration(config);
    this.keys = identity(keys);
    need(![...this.settings.reviewers, ...this.settings.inventory.nodes].some((entry) => entry.key === this.keys.public),
      'KEY', '控制面签名钥须独立');
    this.clock = clock;
    this.store = new Store(path, { role: 'center', config: this.settings, key: keys.public }, schema);
  }

  close() {
    this.store.close();
  }

  getDraft(hash) {
    const row = record(this.store.one('SELECT * FROM drafts WHERE digest=?', hex(hash)), '未找到草稿');
    const result = parse(row.document);
    const { digest: fingerprint, ...body } = result;
    need(fingerprint === hash && digest(body) === hash, 'INTEGRITY', '草稿摘要不一致');
    return { row, result };
  }

  propose(input) {
    const candidate = compile(this.settings.inventory, input);
    const now = this.clock();
    return this.store.write('propose', now, () => {
      const last = this.store.one("SELECT draft FROM releases WHERE status='done' OR (status='expired' AND EXISTS (SELECT 1 FROM live WHERE version=releases.version)) ORDER BY version DESC LIMIT 1");
      const previous = last ? this.getDraft(last.draft).result : null;
      this.store.run('INSERT OR IGNORE INTO drafts VALUES (?,?,?)',
        candidate.digest, json(candidate), now);
      return outcome({ ...candidate, diff: differences(previous, candidate) },
        { draft: candidate.digest, blockers: candidate.issues.length });
    });
  }

  impacts(input) {
    object(input, ['draft']);
    const current = number(this.clock());
    return this.store.atomic(true, () => {
      const { result } = this.getDraft(input.draft);
      const nodes = this.settings.inventory.nodes.map((node) => {
        const version = this.store.one('SELECT version FROM live WHERE node=?', node.id)?.version;
        const installed = version === undefined ? null : this.packageFor({ release: version, node: node.id });
        const estimate = summarizeImpact(node.id, installed, result.assignments[node.id], current);
        return { ...estimate, basis: 'confirmed-policy-assuming-no-local-isolation' };
      });
      return { draft: input.draft, time: current, nodes };
    });
  }

  vote(value) {
    const now = this.clock();
    return this.store.write('vote', now, () => {
      object(value, ['type', 'payload', 'signature']);
      const asserted = approval(value.payload);
      const reviewer = record(this.settings.reviewers.find((entry) => entry.id === asserted.reviewer), '未知审批人');
      const data = approval(checked(value, types.approval, reviewer.key));
      const { row } = this.getDraft(data.draft);
      need(data.time >= row.created && data.time <= now + skew, 'CLOCK', '审批时刻不适用于草稿');
      const prior = this.store.one('SELECT signed_vote FROM votes WHERE draft=? AND reviewer=?', data.draft, reviewer.id);
      need(!prior || prior.signed_vote === json(value), 'VOTE_CONFLICT', '同一审批人的已登记决定不能被改写');
      this.store.run('INSERT OR IGNORE INTO votes VALUES (?,?,?,?)', data.draft, reviewer.id, data.decision, json(value));
      return outcome({ draft: data.draft, reviewer: reviewer.id, role: reviewer.role, decision: data.decision });
    });
  }

  reviewState(input) {
    object(input, ['draft']);
    return this.store.atomic(true, () => {
      const { result, row } = this.getDraft(input.draft);
      const votes = new Map(this.store.all(
        'SELECT reviewer,decision FROM votes WHERE draft=?', result.digest,
      ).map((vote) => [vote.reviewer, vote.decision]));
      const reviewers = this.settings.reviewers.map(({ id, role }) => ({
        reviewer: id,
        role,
        decision: votes.get(id) ?? 'pending',
      }));
      const roles = new Set(reviewers.filter((item) => item.decision === 'approve').map((item) => item.role));
      const declined = reviewers.some((item) => item.decision === 'reject');
      return {
        digest: result.digest,
        description: result.description,
        created: row.created,
        issues: result.issues,
        observations: result.observations,
        reviewers,
        eligible: result.issues.length === 0 && !declined && roles.has('operations') && roles.has('security'),
      };
    });
  }

  authorized(hash) {
    const votes = this.store.all('SELECT * FROM votes WHERE draft=?', hash);
    need(votes.every((vote) => vote.decision === 'approve'), 'REJECTED', '审批存在明确拒绝');
    const roles = new Set();
    for (const vote of votes) {
      const reviewer = record(this.settings.reviewers.find((entry) => entry.id === vote.reviewer), '审批人不在登记表');
      const data = approval(checked(parse(vote.signed_vote), types.approval, reviewer.key));
      need(data.draft === hash && data.reviewer === reviewer.id && data.decision === vote.decision,
        'INTEGRITY', '审批数据与登记记录冲突');
      roles.add(reviewer.role);
    }
    need(roles.has('operations') && roles.has('security'), 'UNAPPROVED', '缺少运行或安全审批');
  }

  begin(input) {
    object(input, ['draft']);
    const now = this.clock();
    return this.store.write('release-begin', now, () => {
      const { result } = this.getDraft(input.draft);
      need(result.issues.length === 0, 'BLOCKED', '草稿存在保护、探针或容量阻断项');
      this.authorized(result.digest);
      need(!this.store.one("SELECT 1 FROM releases WHERE status IN ('preparing','activating')"),
        'IN_PROGRESS', '仍有发布未结');
      const latest = this.store.one("SELECT draft, status, expires FROM releases WHERE status IN ('done','expired') ORDER BY version DESC LIMIT 1");
      need(!(latest?.draft === input.draft && latest.status === 'done' && latest.expires > now),
        'NO_CHANGE', '该草稿仍为有效的已部署版本');
      const old = this.store.one('SELECT max(version) AS version FROM releases').version ?? 0;
      const version = old + 1;
      const expires = now + result.ttlMs;
      this.store.run("INSERT INTO releases VALUES (?,?,?,?,'preparing',NULL,NULL)",
        version, result.digest, now, expires);
      for (const node of this.settings.inventory.nodes) {
        const base = this.store.one('SELECT version FROM live WHERE node=?', node.id)?.version ?? 0;
        const assignment = result.assignments[node.id];
        const payload = { node: node.id, release: version, draft: result.digest, base, issued: now, expires, assignment };
        const packet = signed(types.package, payload, this.keys.private);
        this.store.run('INSERT INTO targets VALUES (?,?,?,?,?,NULL,NULL,NULL,NULL)', version, node.id, base, json(packet), digest(packet));
      }
      return outcome(this.releaseInfo(version));
    });
  }

  getRelease(version) {
    return record(this.store.one('SELECT * FROM releases WHERE version=?', number(version, 1)), '发布不存在');
  }

  getTarget(version, node) {
    return record(this.store.one('SELECT * FROM targets WHERE version=? AND node=?', number(version, 1), name(node)),
      '该节点不在此发布中');
  }

  packageFor(input) {
    object(input, ['release', 'node']);
    const release = this.getRelease(input.release);
    need(release.status !== 'canceled', 'STATE', '发布已取消');
    const target = this.getTarget(input.release, input.node);
    const packet = parse(target.packet);
    need(digest(packet) === target.packet_hash, 'INTEGRITY', '目标策略包摘要不符');
    return packet;
  }

  releaseInfo(version) {
    const release = this.getRelease(version);
    const targets = this.store.all(`SELECT node,base,packet_hash,prepared IS NOT NULL AS prepared,
      permit IS NOT NULL AS authorized, active IS NOT NULL AS active,
      recovery IS NOT NULL AS observed FROM targets WHERE version=? ORDER BY node`, version);
    return { ...release, targets };
  }

  history(limit = 50) {
    return this.store.all('SELECT * FROM releases ORDER BY version DESC LIMIT ?', number(limit, 1, 200));
  }

  receive(value) {
    const now = this.clock();
    return this.store.write('edge-receipt', now, () => {
      object(value, ['type', 'payload', 'signature']);
      const node = record(this.settings.inventory.nodes.find((item) => item.id === value.payload?.node), '回执节点未知');
      const data = checkReceipt(value, node.key, node.id);
      const release = this.getRelease(data.release);
      const target = this.getTarget(data.release, node.id);
      need(data.packageHash === target.packet_hash && data.old === target.base, 'RECEIPT', '回执包或原版本不符');
      need(data.time >= release.opened - skew && data.time <= now + skew, 'CLOCK', '回执时刻不可信');
      const field = data.phase === 'prepared' ? 'prepared' : 'active';
      const existing = target[field];
      if (existing) {
        need(json(value) === existing, 'RECEIPT_CONFLICT', '阶段回执与已登记材料冲突');
        return outcome(this.releaseInfo(data.release), { release: data.release, node: node.id, replay: true });
      }
      need(release.status !== 'canceled', 'STATE', '取消发布不能登记新回执');
      if (field === 'active') {
        need(['activating', 'expired'].includes(release.status) && target.prepared && target.permit,
          'STATE', '未经准许的激活');
        if (target.recovery) {
          need(parse(target.recovery).payload.current === data.release, 'RECEIPT_CONFLICT',
            '迟到激活回执与节点到期观察冲突');
        }
        const permit = parse(target.permit).payload;
        need(data.time >= permit.issued - skew && data.time < release.expires && !data.isolated,
          'RECEIPT', '激活回执超出许可或仍隔离');
        this.store.run('UPDATE targets SET active=? WHERE version=? AND node=?', json(value), data.release, node.id);
        this.store.run(`INSERT INTO live(node,version) VALUES (?,?) ON CONFLICT(node)
          DO UPDATE SET version=max(live.version,excluded.version)`, node.id, data.release);
        if (release.status === 'activating'
          && !this.store.one('SELECT 1 FROM targets WHERE version=? AND active IS NULL', data.release)) {
          this.store.run("UPDATE releases SET status='done',closed=? WHERE version=?", now, data.release);
        }
      } else {
        need(release.status === 'preparing' && data.time < release.expires, 'STATE', '准备回执已不适用');
        this.store.run('UPDATE targets SET prepared=? WHERE version=? AND node=?', json(value), data.release, node.id);
      }
      return outcome(this.releaseInfo(data.release), { release: data.release, node: node.id, phase: data.phase });
    });
  }

  authorize(input) {
    object(input, ['release']);
    const now = this.clock();
    return this.store.write('authorize', now, () => {
      const release = this.getRelease(input.release);
      need(['preparing', 'activating'].includes(release.status) && now < release.expires,
        'STATE', '发布不可激活');
      const rows = this.store.all('SELECT * FROM targets WHERE version=? ORDER BY node', release.version);
      need(rows.every((row) => row.prepared !== null && !parse(row.prepared).payload.isolated),
        'NOT_READY', '有目标未准备或处于隔离');
      if (release.status === 'preparing') {
        for (const row of rows) {
          const data = { node: row.node, release: release.version, base: row.base, packageHash: row.packet_hash,
            issued: now, expires: release.expires };
          const permit = signed(types.permit, data, this.keys.private);
          this.store.run('UPDATE targets SET permit=? WHERE version=? AND node=?', json(permit), release.version, row.node);
        }
        this.store.run("UPDATE releases SET status='activating' WHERE version=?", release.version);
      }
      return outcome({ ...this.releaseInfo(release.version), permits: this.store.all(
        'SELECT permit FROM targets WHERE version=? ORDER BY node', release.version).map((row) => parse(row.permit)) },
      { release: release.version, nodes: rows.map((row) => row.node) });
    });
  }

  reconcile(value) {
    const now = this.clock();
    return this.store.write('expiry-reconcile', now, () => {
      object(value, ['type', 'payload', 'signature']);
      const node = record(this.settings.inventory.nodes.find((entry) => entry.id === value.payload?.node),
        '未知观察节点');
      const data = checkRecovery(value, node.key, node.id);
      const release = this.getRelease(data.release);
      const target = this.getTarget(release.version, node.id);
      need(['activating', 'expired'].includes(release.status) && now >= release.expires
        && data.time >= release.expires && data.time <= now + skew, 'STATE', '发布尚不可执行到期核对');
      need(data.packageHash === target.packet_hash && [target.base, data.release].includes(data.current),
        'RECEIPT', '到期观察与策略包不符');
      if (target.recovery !== null) {
        need(parse(target.recovery).payload.current === data.current, 'RECEIPT_CONFLICT', '到期观察互相冲突');
      } else {
        need(!target.active || data.current === data.release, 'RECEIPT_CONFLICT', '到期观察与已激活记录冲突');
        this.store.run('UPDATE targets SET recovery=? WHERE version=? AND node=?', json(value), data.release, node.id);
        if (data.current === data.release) {
          this.store.run(`INSERT INTO live VALUES (?,?) ON CONFLICT(node)
            DO UPDATE SET version=max(live.version,excluded.version)`, node.id, data.release);
        }
      }
      if (release.status === 'activating' &&
          !this.store.one('SELECT 1 FROM targets WHERE version=? AND recovery IS NULL AND active IS NULL', data.release)) {
        this.store.run("UPDATE releases SET status='expired',closed=? WHERE version=?", now, data.release);
      }
      return outcome(this.releaseInfo(data.release), { node: node.id, release: data.release, current: data.current });
    });
  }

  cancel(input) {
    object(input, ['release', 'reason']);
    label(input.reason);
    const now = this.clock();
    return this.store.write('cancel', now, () => {
      const release = this.getRelease(input.release);
      need(release.status === 'preparing', 'STATE', '已有激活凭证的发布不能本地取消');
      this.store.run("UPDATE releases SET status='canceled',closed=?,reason=? WHERE version=?", now, input.reason, release.version);
      return outcome(this.releaseInfo(release.version));
    });
  }

  progress() {
    return this.store.atomic(true, () => rolloutView(this.store, this.settings.inventory, number(this.clock())));
  }

  evidence(input) {
    object(input, ['node']);
    return this.store.atomic(true, () => nodeEvidence(this.store, this.settings.inventory, input.node));
  }

  verify() {
    return this.store.atomic(true, () => inspectController(this));
  }
}
