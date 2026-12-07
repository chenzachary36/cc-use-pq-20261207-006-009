import { approval, checkPackage, checkPermit, checkReceipt, checkRecovery, skew, types } from './messages.js';
import { checked, digest, name, need } from '../shared/values.js';
import { parse, record } from '../shared/store.js';

function phase(target) {
  if (target.active !== null) {
    return 'active';
  }
  if (target.recovery !== null) {
    return 'observed';
  }
  if (target.permit !== null) {
    return 'authorized';
  }
  return target.prepared === null ? 'queued' : 'prepared';
}

export function rolloutView(store, inventory, now) {
  const ongoing = store.one(`SELECT version,draft,status,expires FROM releases
    WHERE status IN ('preparing','activating') ORDER BY version DESC LIMIT 1`) ?? null;
  const nodes = inventory.nodes.map((node) => {
    const live = store.one('SELECT version FROM live WHERE node=?', node.id)?.version ?? 0;
    const recorded = live ? store.one('SELECT expires FROM releases WHERE version=?', live) : null;
    const usable = recorded !== null && recorded.expires > now;
    const expected = ongoing && store.one('SELECT * FROM targets WHERE version=? AND node=?', ongoing.version, node.id);
    return {
      node: node.id,
      zone: node.zone,
      confirmedVersion: live,
      confirmedExpires: recorded?.expires ?? null,
      confirmedWithinWindow: usable,
      pending: expected ? {
        release: expected.version,
        base: expected.base,
        phase: phase(expected),
        needsExpiryEvidence: ongoing.status === 'activating' && ongoing.expires <= now
          && expected.recovery === null && expected.active === null,
      } : null,
    };
  });
  return { time: now, ongoing, nodes };
}

export function nodeEvidence(store, inventory, nodeName) {
  const node = record(inventory.nodes.find((entry) => entry.id === name(nodeName)), '节点不存在');
  return store.all(`SELECT r.version,r.draft,r.status,t.base,t.packet_hash,t.prepared,t.permit,t.active,t.recovery
    FROM targets t JOIN releases r ON t.version=r.version WHERE t.node=? ORDER BY r.version`, node.id).map((row) => {
    const { active, prepared, permit, recovery, ...meta } = row;
    return {
      ...meta,
      prepared: prepared === null ? null : parse(prepared),
      permit: permit === null ? null : parse(permit),
      active: active === null ? null : parse(active),
      recovery: recovery === null ? null : parse(recovery),
    };
  });
}

function integrity(condition, message) {
  need(condition, 'INTEGRITY', message);
}

function receipt(data, row, phaseName, key, release) {
  const value = checkReceipt(parse(data), key, row.node);
  integrity(value.phase === phaseName && value.release === row.version && value.old === row.base
    && value.packageHash === row.packet_hash && value.time >= release.opened - skew
    && value.time < release.expires, '阶段回执和发布范围不一致');
  return value;
}

export function inspectController(controller) {
  const { store, keys } = controller;
  const { inventory, reviewers } = controller.settings;
  const audit = store.verifyAudit();
  for (const vote of store.all('SELECT * FROM votes')) {
    const reviewer = record(reviewers.find((item) => item.id === vote.reviewer), '审批人不在登记表');
    const value = approval(checked(parse(vote.signed_vote), types.approval, reviewer.key));
    integrity(value.reviewer === vote.reviewer && value.draft === vote.draft && value.decision === vote.decision,
      '审查凭据与登记不同');
  }
  const knownLive = new Map();
  let targets = 0;
  let previous = 0;
  for (const release of store.all('SELECT * FROM releases ORDER BY version')) {
    integrity(release.version === ++previous, '发布序号断开');
    const draft = controller.getDraft(release.draft).result;
    const rows = store.all('SELECT * FROM targets WHERE version=? ORDER BY node', release.version);
    integrity(rows.length === inventory.nodes.length, '发布缺少预期目标');
    for (const row of rows) {
      const node = record(inventory.nodes.find((entry) => entry.id === row.node), '未知发布目标');
      const bundle = parse(row.packet);
      const packet = checkPackage(bundle, keys.public, row.node);
      integrity(packet.release === release.version && packet.draft === release.draft && packet.base === row.base
        && packet.issued === release.opened && packet.expires === release.expires
        && digest(packet.assignment) === digest(draft.assignments[row.node])
        && digest(bundle) === row.packet_hash, '策略包与发布草稿不一致');
      integrity(row.base === (knownLive.get(row.node) ?? 0), '目标发布基线不符合之前的安装证据');
      const prepared = row.prepared && receipt(row.prepared, row, 'prepared', node.key, release);
      if (row.permit) {
        const permit = checkPermit(parse(row.permit), keys.public, row.node);
        integrity(prepared && !prepared.isolated && permit.release === row.version && permit.base === row.base
          && permit.packageHash === row.packet_hash && permit.expires === release.expires, '激活凭证与准备材料不符');
      }
      if (row.active) {
        const active = receipt(row.active, row, 'active', node.key, release);
        integrity(row.permit && !active.isolated, '节点激活证据不完整');
        knownLive.set(row.node, row.version);
      }
      if (row.recovery) {
        const observed = checkRecovery(parse(row.recovery), node.key, row.node);
        integrity(row.permit && observed.packageHash === row.packet_hash && observed.release === row.version
          && observed.time >= release.expires && [row.base, row.version].includes(observed.current)
          && (!row.active || observed.current === row.version), '到期观察与发布事实冲突');
        if (observed.current === row.version) {
          knownLive.set(row.node, row.version);
        }
      }
      integrity(release.status !== 'done' || row.active, '已完结发布缺少激活回执');
      integrity(release.status !== 'expired' || row.recovery || row.active, '到期发布仍有未核对的目标');
      integrity(release.status !== 'canceled' || !row.permit, '取消发布仍可激活');
      targets++;
    }
  }
  const live = store.all('SELECT * FROM live ORDER BY node');
  integrity(live.length === knownLive.size && live.every((row) => knownLive.get(row.node) === row.version),
    '当前版本必须能由已核验的激活或到期证据重建');
  return { audit, targets, releases: previous, installed: live };
}
