import { array, digest, need, number, object } from '../shared/values.js';
import { flow } from '../planner/net.js';
import { json, outcome, parse } from '../shared/store.js';

export function recordObservations(store, inputs, decide, now) {
  const results = [];
  for (const input of array(inputs, 1, 200)) {
    flow(input);
    const decision = decide(input);
    const row = store.run('INSERT INTO observations(time,version,flow,decision) VALUES (?,?,?,?)',
      now, decision.version, json(input), json(decision));
    results.push({ id: Number(row.lastInsertRowid), decision });
  }
  return outcome(results, { results, flows: inputs.map(digest) });
}

export function readObservations(store, query) {
  object(query, [], ['after', 'limit', 'version', 'effect']);
  const release = query.version === undefined ? null : number(query.version);
  const effect = query.effect ?? null;
  need(effect === null || ['allow', 'deny'].includes(effect), 'INPUT', '观察筛选动作无效');
  return store.all(`SELECT * FROM observations WHERE id>? AND (? IS NULL OR version=?)
    AND (? IS NULL OR json_extract(decision,'$.effect')=?) ORDER BY id LIMIT ?`,
  number(query.after ?? 0), release, release, effect, effect, number(query.limit ?? 50, 1, 500)).map((row) => ({
    id: row.id, time: row.time, version: row.version, flow: parse(row.flow), decision: parse(row.decision),
  }));
}

export function observationCounts(store, input) {
  object(input, [], ['version', 'start', 'end']);
  const version = input.version === undefined ? null : number(input.version);
  const start = number(input.start ?? 0);
  const end = number(input.end ?? Number.MAX_SAFE_INTEGER, start);
  return store.all(`SELECT version,json_extract(decision,'$.effect') AS effect,
    json_extract(decision,'$.reason') AS reason,COUNT(*) AS observed
    FROM observations WHERE time>=? AND time<? AND (? IS NULL OR version=?)
    GROUP BY version,effect,reason ORDER BY version,effect,reason`, start, end, version, version);
}
