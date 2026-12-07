import { DatabaseSync } from 'node:sqlite';
import { canonical, digest, need, number, PolicyError } from './values.js';

export const json = canonical;
export const parse = JSON.parse;

export class Store {
  constructor(path, scope, schema) {
    this.db = new DatabaseSync(path);
    try {
      this.db.exec('PRAGMA busy_timeout=2000; PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL');
      this.db.exec('BEGIN IMMEDIATE');
      try {
        this.db.exec(`
          CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL) STRICT;
          CREATE TABLE IF NOT EXISTS events(
            sequence INTEGER PRIMARY KEY,
            time INTEGER NOT NULL,
            kind TEXT NOT NULL,
            data_hash TEXT NOT NULL,
            parent TEXT,
            hash TEXT NOT NULL
          ) STRICT;
        `);
        this.run('INSERT OR IGNORE INTO settings VALUES (1,?)', digest(scope));
        need(this.one('SELECT scope FROM settings WHERE id=1').scope === digest(scope), 'SCOPE',
          '数据库绑定到另一节点或公钥配置');
        this.db.exec(schema);
        this.db.exec('COMMIT');
      } catch (error) {
        this.db.exec('ROLLBACK');
        throw error;
      }
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  one(command, ...values) {
    return this.db.prepare(command).get(...values);
  }

  all(command, ...values) {
    return this.db.prepare(command).all(...values);
  }

  run(command, ...values) {
    return this.db.prepare(command).run(...values);
  }

  close() {
    this.db.close();
  }

  atomic(readOnly, action) {
    this.db.exec(readOnly ? 'BEGIN' : 'BEGIN IMMEDIATE');
    try {
      const value = action();
      this.db.exec('COMMIT');
      return value;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  write(kind, now, action) {
    number(now);
    return this.atomic(false, () => {
      const last = this.one('SELECT * FROM events ORDER BY sequence DESC LIMIT 1');
      need(!last || now >= last.time, 'CLOCK', '时钟先于本地已记录操作');
      const { result, audit } = action();
      const row = {
        sequence: (last?.sequence ?? 0) + 1,
        time: now,
        kind,
        data_hash: digest(audit),
        parent: last?.hash ?? null,
      };
      this.run('INSERT INTO events VALUES (?,?,?,?,?,?)',
        row.sequence, row.time, row.kind, row.data_hash, row.parent, digest(row));
      return result;
    });
  }

  audit(after, limit) {
    return this.all('SELECT * FROM events WHERE sequence>? ORDER BY sequence LIMIT ?',
      number(after), number(limit, 1, 500));
  }

  verifyAudit() {
    let parent = null;
    let sequence = 0;
    let time = 0;
    for (const { hash, ...row } of this.db.prepare('SELECT * FROM events ORDER BY sequence').iterate()) {
      need(row.sequence === ++sequence && row.time >= time && row.parent === parent
        && hash === digest(row), 'AUDIT', '审计历史不一致');
      time = row.time;
      parent = hash;
    }
    need(this.one('PRAGMA quick_check').quick_check === 'ok' && !this.one('PRAGMA foreign_key_check'),
      'INTEGRITY', '数据库持久结构不一致');
    return { count: sequence, head: parent, time };
  }
}

export function outcome(result, audit = result) {
  return { result, audit };
}

export function record(row, message) {
  if (!row) {
    throw new PolicyError('NOT_FOUND', message);
  }
  return row;
}
