import { createHash, createPublicKey, createPrivateKey, generateKeyPairSync, sign, verify } from 'node:crypto';

export class PolicyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PolicyError';
    this.code = code;
  }
}

export function need(condition, code, message) {
  if (!condition) {
    throw new PolicyError(code, message);
  }
}

export function object(value, keys, optional = []) {
  need(value && [Object.prototype, null].includes(Object.getPrototypeOf(value)),
    'INPUT', '必须传入 JSON 对象');
  need(keys.every((key) => Object.hasOwn(value, key))
    && Object.keys(value).every((key) => keys.includes(key) || optional.includes(key)),
    'INPUT', '字段集合不符合契约');
  return value;
}

export function name(value) {
  need(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/u.test(value),
    'INPUT', '标识必须由小写字母、数字或连字符组成');
  return value;
}

export function number(value, min = 0, max = Number.MAX_SAFE_INTEGER) {
  need(Number.isSafeInteger(value) && value >= min && value <= max, 'INPUT', '整数超出范围');
  return value;
}

export function label(value, limit = 200) {
  need(typeof value === 'string' && value === value.trim() && value.length > 0 && value.length <= limit
    && !/[\x00-\x1f\x7f]/u.test(value), 'INPUT', '文本为空或包含控制字符');
  return value;
}

export function array(value, min = 0, max = 200) {
  need(Array.isArray(value) && value.length >= min && value.length <= max, 'INPUT', '数组长度超出范围');
  return value;
}

export function unique(list, get) {
  const keys = list.map(get);
  need(new Set(keys).size === keys.length, 'INPUT', '标识出现重复');
  return list;
}

export function hex(value) {
  need(typeof value === 'string' && /^[0-9a-f]{64}$/u.test(value), 'INPUT', '摘要格式无效');
  return value;
}

function encode(value, level) {
  need(level <= 24, 'INPUT', 'JSON 结构过深');
  if (value === null || ['string', 'boolean'].includes(typeof value)) {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    need(Number.isFinite(value), 'INPUT', '不能规范化非有限数字');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + Array.from(value, (item) => encode(item, level + 1)).join(',') + ']';
  }
  need(value && [Object.prototype, null].includes(Object.getPrototypeOf(value)),
    'INPUT', '不能规范化此值');
  const entries = Object.keys(value).sort().map((key) => JSON.stringify(key) + ':' + encode(value[key], level + 1));
  return '{' + entries.join(',') + '}';
}

export function canonical(value) {
  return encode(value, 0);
}

export function digest(value) {
  return createHash('sha256').update(canonical(value)).digest('hex');
}

function keyBytes(encoded, size) {
  need(typeof encoded === 'string' && encoded.length <= 180, 'INPUT', '签名材料格式无效');
  const bytes = Buffer.from(encoded, 'base64');
  need(bytes.length === size && bytes.toString('base64') === encoded, 'INPUT', '只接受规范 Base64');
  return bytes;
}

export function publicKey(encoded) {
  try {
    const key = createPublicKey({ key: keyBytes(encoded, 44), format: 'der', type: 'spki' });
    need(key.asymmetricKeyType === 'ed25519' && key.export({ format: 'der', type: 'spki' }).toString('base64') === encoded,
      'KEY', '只接受 Ed25519 公钥');
    return key;
  } catch {
    throw new PolicyError('KEY', '公钥不能解析');
  }
}

function privateKey(encoded) {
  try {
    const key = createPrivateKey({ key: keyBytes(encoded, 48), format: 'der', type: 'pkcs8' });
    need(key.asymmetricKeyType === 'ed25519' && key.export({ format: 'der', type: 'pkcs8' }).toString('base64') === encoded,
      'KEY', '只接受 Ed25519 私钥');
    return key;
  } catch {
    throw new PolicyError('KEY', '私钥不能解析');
  }
}

export function keypair() {
  const keys = generateKeyPairSync('ed25519');
  return {
    public: keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
    private: keys.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
  };
}

export function identity(keys) {
  object(keys, ['public', 'private']);
  publicKey(keys.public);
  const derived = createPublicKey(privateKey(keys.private)).export({ format: 'der', type: 'spki' });
  need(derived.toString('base64') === keys.public, 'KEY', '公私钥不匹配');
  return { ...keys };
}

export function signed(type, payload, key) {
  const signature = sign(null, Buffer.from(canonical([type, payload])), privateKey(key)).toString('base64');
  return { type, payload, signature };
}

export function checked(value, type, key) {
  object(value, ['type', 'payload', 'signature']);
  need(value.type === type, 'FORMAT', '报文类型不符');
  need(verify(null, Buffer.from(canonical([type, value.payload])), publicKey(key), keyBytes(value.signature, 64)),
    'SIGNATURE', '签名核验失败');
  return value.payload;
}
