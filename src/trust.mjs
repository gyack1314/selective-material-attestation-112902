// 本地第三方签记：Node 内置 Ed25519，无需外部身份服务或网络。
// 合成环境用由来源标识派生的确定性密钥，保证编译产物可重复、测试可断言；
// 真实部署可改用随机密钥注册表（createRegistry / loadRegistry）。

import crypto from 'node:crypto';

export const SIGN_ALG = 'Ed25519';
const DOMAIN = 'selective-material-attestation/v1';

// Ed25519 PKCS#8 DER 的固定前缀（版本 + AlgorithmIdentifier + OCTET STRING 头），
// 后接 32 字节种子即可构造完整私钥。
const ED25519_PKCS8_PREFIX = Buffer.from(
  '302e020100300506032b657004220420',
  'hex',
);

export function deterministicSeed(label) {
  return crypto.createHash('sha256').update(`${DOMAIN}/${label}`).digest();
}

function privateKeyFromSeed(seed) {
  const der = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  return crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

const keyCache = new Map();

export function sourceKeyPair(sourceId) {
  if (keyCache.has(sourceId)) return keyCache.get(sourceId);
  const privateKey = privateKeyFromSeed(deterministicSeed(`source/${sourceId}`));
  const jwk = privateKey.export({ format: 'jwk' });
  const publicKey = crypto.createPublicKey(privateKey);
  const pair = {
    sourceId,
    privateKey,
    publicKey,
    publicJwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
    publicKeyBase64: Buffer.from(jwk.x, 'base64url').toString('base64'),
  };
  keyCache.set(sourceId, pair);
  return pair;
}

export function factoryKeyPair(factoryId = 'parts-factory') {
  return sourceKeyPair(`factory/${factoryId}`);
}

/** 稳定的规范化 JSON：对象键排序，数组保序，忽略 undefined。 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((key) => value[key] !== undefined)
    .sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
}

export function canonicalBytes(value) {
  return Buffer.from(canonicalJson(value), 'utf8');
}

/** 对对象中除 signatureField 之外的全部内容签名，返回 base64 签名。 */
export function signObject(payload, privateKey, signatureField = 'signature') {
  const { [signatureField]: _ignored, ...unsigned } = payload;
  const signature = crypto.sign(null, canonicalBytes(unsigned), privateKey);
  return signature.toString('base64');
}

export function verifyObjectSignature(payload, signatureField, publicKeyLike) {
  const signatureB64 = payload?.[signatureField];
  if (typeof signatureB64 !== 'string' || !signatureB64) return false;
  try {
    const { [signatureField]: _ignored, ...unsigned } = payload;
    const publicKey =
      typeof publicKeyLike === 'string'
        ? crypto.createPublicKey({
            key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(publicKeyLike, 'base64').toString('base64url') },
            format: 'jwk',
          })
        : publicKeyLike;
    return crypto.verify(
      null,
      canonicalBytes(unsigned),
      publicKey,
      Buffer.from(signatureB64, 'base64'),
    );
  } catch {
    return false;
  }
}

export function jwkToPublicKey(jwk) {
  return crypto.createPublicKey({ key: jwk, format: 'jwk' });
}

export function publicKeyMatchesJwk(publicKeyObject, jwk) {
  try {
    const exported = publicKeyObject.export({ format: 'jwk' });
    return exported.kty === jwk.kty && exported.crv === jwk.crv && exported.x === jwk.x;
  } catch {
    return false;
  }
}

/**
 * 构建（确定性的）可信来源注册表：采购端查验时用它把包内公钥钉到 admittedSources。
 */
export function buildTrustRegistry(admittedSources, factoryId = 'parts-factory') {
  const sources = {};
  for (const source of admittedSources) {
    const pair = sourceKeyPair(source);
    sources[source] = { alg: SIGN_ALG, publicKey: pair.publicJwk };
  }
  const factory = factoryKeyPair(factoryId);
  return {
    format: 'local-trust-registry/v1',
    alg: SIGN_ALG,
    deterministic: true,
    admittedSources: [...admittedSources],
    factory: { id: factoryId, publicKey: factory.publicJwk },
    sources,
  };
}

export function sha256Text(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

export function sha256FileBuffer(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}
