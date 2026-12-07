import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

for (const base of ['bin', 'shared', 'planner', 'rollout', 'gateway', 'tests']) {
  for (const item of readdirSync(base).filter((file) => file.endsWith('.js'))) {
    const result = spawnSync(process.execPath, ['--check', join(base, item)], { stdio: 'inherit' });
    if (result.status !== 0) {
      process.exit(result.status || 1);
    }
  }
}
console.log('JavaScript syntax verified');
