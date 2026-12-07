import { stat, writeFile, mkdir, open } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { Controller } from '../rollout/center.js';
import { Edge } from '../gateway/receiver.js';
import { signApproval } from '../rollout/messages.js';
import { keypair, need, identity, object } from '../shared/values.js';

const inputLimit = 2 * 1024 * 1024;
const commands = {
  center: new Map([
    ['propose', ['propose', 'required']],
    ['impacts', ['impacts', 'required']],
    ['vote', ['vote', 'required']],
    ['review-state', ['reviewState', 'required']],
    ['begin', ['begin', 'required']],
    ['package', ['packageFor', 'required']],
    ['receipt', ['receive', 'required']],
    ['authorize', ['authorize', 'required']],
    ['cancel', ['cancel', 'required']],
    ['reconcile', ['reconcile', 'required']],
    ['history', ['history', 'none']],
    ['progress', ['progress', 'none']],
    ['evidence', ['evidence', 'required']],
    ['status', ['releaseInfo', 'release']],
    ['verify', ['verify', 'none']],
  ]),
  edge: new Map([
    ['prepare', ['prepare', 'required']],
    ['activate', ['activate', 'required']],
    ['expiry', ['expiryEvidence', 'required']],
    ['isolation', ['isolation', 'required']],
    ['observe', ['observe', 'required']],
    ['observe-batch', ['observeBatch', 'required']],
    ['counts', ['counts', 'optional']],
    ['observations', ['observations', 'optional']],
    ['status', ['status', 'none']],
    ['verify', ['verify', 'none']],
  ]),
};

async function stdinText() {
  const chunks = [];
  let length = 0;
  for await (const chunk of process.stdin) {
    length += chunk.length;
    need(length <= inputLimit, 'INPUT', '请求过大');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function readJson(path, secret = false) {
  let bytes;
  if (path === '-') {
    need(!secret, 'KEY', '密钥必须来自独立私有文件');
    bytes = await stdinText();
  } else {
    const file = await open(path, 'r');
    try {
      const info = await file.stat();
      need(info.isFile() && info.size <= inputLimit, 'INPUT', '请求必须是符合大小限制的普通文件');
      need(!secret || (info.mode & 0o077) === 0, 'KEY', '密钥文件权限过宽');
      const chunks = [];
      let total = 0;
      for await (const chunk of file.createReadStream({ autoClose: false })) {
        total += chunk.length;
        need(total <= inputLimit, 'INPUT', '请求过大');
        chunks.push(chunk);
      }
      bytes = Buffer.concat(chunks);
    } finally {
      await file.close();
    }
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
}

async function privateDatabase(path) {
  const directory = dirname(resolve(path));
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const info = await stat(directory);
  need(info.isDirectory() && (info.mode & 0o077) === 0, 'IO', '账本目录只允许本用户访问');
  const file = await open(path, 'a', 0o600);
  try {
    const target = await file.stat();
    need(target.isFile() && (target.mode & 0o077) === 0, 'IO', '账本文件权限过宽');
  } finally {
    await file.close();
  }
}

function usage() {
  return [
    'node bin/fieldnet.js keygen <密钥文件>',
    'node bin/fieldnet.js sign-vote <密钥文件> <JSON文件或->',
    'node bin/fieldnet.js center|edge <数据库> <配置文件> <密钥文件> <操作> [JSON文件或-]',
    ...Object.entries(commands).map(([mode, operations]) => mode + ': ' + [...operations.keys()].join(' ')),
  ].join('\n');
}

async function run(args) {
  if (args[0] === 'keygen') {
    need(args.length === 2, 'INPUT', '需要独立密钥文件路径');
    const key = keypair();
    await writeFile(args[1], JSON.stringify(key), { flag: 'wx', mode: 0o600 });
    return { public: key.public };
  }
  if (args[0] === 'sign-vote') {
    need(args.length === 3, 'INPUT', '需要密钥文件与审批内容');
    const key = identity(await readJson(args[1], true));
    const vote = await readJson(args[2]);
    return signApproval(vote, key.private);
  }
  const [mode, db, configuration, keyFile, operation, input] = args;
  need(args.length >= 5 && args.length <= 6 && Object.hasOwn(commands, mode)
    && commands[mode].has(operation), 'INPUT', '未知操作');
  const [method, required] = commands[mode].get(operation);
  need(required !== 'none' || input === undefined, 'INPUT', '操作无须参数');
  need(!['required', 'release'].includes(required) || input !== undefined, 'INPUT', '操作需要请求文件');
  const data = input === undefined ? [] : [await readJson(input)];
  if (required === 'release') {
    data[0] = object(data[0], ['release']).release;
  }
  need(db !== '-' && configuration !== '-' && ![configuration, keyFile].map((path) => resolve(path)).includes(resolve(db)),
    'INPUT', '配置、账本、密钥须使用独立文件');
  const conf = await readJson(configuration);
  const key = await readJson(keyFile, true);
  await privateDatabase(db);
  const worker = mode === 'center' ? new Controller(db, conf, key) : new Edge(db, conf, key);
  try {
    return worker[method](...data);
  } finally {
    worker.close();
  }
}

if (process.argv.length === 3 && process.argv[2] === '--help') {
  console.log(usage());
} else {
  try {
    console.log(JSON.stringify(await run(process.argv.slice(2)), null, 2));
  } catch (error) {
    console.error(JSON.stringify({ code: error.code ?? 'INPUT', message: error.message }));
    process.exitCode = 1;
  }
}
