// 加载并校验本地材料声明（case.json）与披露合同（policy.json）。
// 只依赖 Node 内置模块；输入目录可通过参数替换，便于复用与离线测试。

import { readFile } from 'node:fs/promises';
import { resolve, basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { parseFact } from './facts.mjs';

export class MaterialError extends Error {
  constructor(file, message, code = 'MATERIAL_INVALID', cause) {
    super(`${file}：${message}`);
    this.name = 'MaterialError';
    this.code = code;
    this.file = file;
    if (cause) this.cause = cause;
  }
}

const isPlainObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

async function readJson(filePath, label) {
  let bytes;
  try {
    bytes = await readFile(filePath);
  } catch (error) {
    throw new MaterialError(label, `无法读取：${error.message}`, 'MATERIAL_READ', error);
  }
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch (error) {
    throw new MaterialError(label, '不是合法的 UTF-8 文本', 'MATERIAL_ENCODING', error);
  }
  if (!text.trim()) throw new MaterialError(label, '空资料', 'MATERIAL_EMPTY');
  let value;
  try {
    value = JSON.parse(text);
  } catch (error) {
    throw new MaterialError(label, `JSON 解析失败：${error.message}`, 'MATERIAL_JSON', error);
  }
  if (!isPlainObject(value)) throw new MaterialError(label, 'JSON 资料应为对象', 'MATERIAL_SHAPE');
  return { value, bytes, text };
}

function requireArray(obj, key, file) {
  if (!Array.isArray(obj[key]) || obj[key].length === 0) {
    throw new MaterialError(file, `字段 ${key} 必须是非空数组`);
  }
  return obj[key];
}

export async function loadMaterials(options = {}) {
  const {
    inputDir,
    declarationPath,
    contractPath,
    casePath,
    policyPath,
    filePaths,
  } = options;

  let declarationFile;
  let contractFile;

  if (declarationPath && contractPath) {
    declarationFile = resolve(declarationPath);
    contractFile = resolve(contractPath);
  } else if (casePath && policyPath) {
    // 库约定：casePath 指材料声明，policyPath 指披露合同。
    declarationFile = resolve(casePath);
    contractFile = resolve(policyPath);
  } else {
    let candidates;
    if (filePaths && filePaths.length) {
      candidates = filePaths.map((p) => resolve(p));
    } else {
      const dir = resolve(inputDir ?? fileURLToPath(new URL('../inputs/', import.meta.url)));
      candidates = [join(dir, 'case.json'), join(dir, 'policy.json')];
    }
    const classified = await classifyMaterialFiles(candidates);
    declarationFile = classified.declaration;
    contractFile = classified.contract;
  }

  const declarationName = basename(declarationFile);
  const contractName = basename(contractFile);
  const declarationLoaded = await readJson(declarationFile, declarationName);
  const contractLoaded = await readJson(contractFile, contractName);
  const caseData = validateCase(declarationLoaded.value, declarationName);
  const policy = validatePolicy(contractLoaded.value, contractName, caseData);

  return {
    caseData,
    policy,
    paths: {
      declarationFile,
      contractFile,
      // 兼容旧命名：caseFile 即材料声明文件，policyFile 即合同文件。
      caseFile: declarationFile,
      policyFile: contractFile,
    },
    roles: {
      declaration: declarationName,
      contract: contractName,
    },
    hashes: {
      [declarationName]: sha256(declarationLoaded.bytes),
      [contractName]: sha256(contractLoaded.bytes),
    },
  };
}

function isDeclarationShape(value) {
  return isPlainObject(value) && Array.isArray(value.offers) && (isPlainObject(value.unknowns) || isPlainObject(value.threshold));
}

function isContractShape(value) {
  return isPlainObject(value) && Array.isArray(value.requests) &&
    (isPlainObject(value.holders) || isPlainObject(value.lots) || isPlainObject(value.sources) || isPlainObject(value.available));
}

/**
 * 按内容形状识别“材料声明”与“披露合同”，不依赖文件名约定
 * （本仓库 inputs 下两个文件名的语义与直觉相反，自动识别可避免接错）。
 */
export async function classifyMaterialFiles(paths) {
  const declarations = [];
  const contracts = [];
  for (const file of paths) {
    const loaded = await readJson(file, basename(file));
    if (isDeclarationShape(loaded.value)) declarations.push(file);
    if (isContractShape(loaded.value)) contracts.push(file);
  }
  if (declarations.length !== 1 || contracts.length !== 1) {
    throw new MaterialError(
      basename(paths[0] ?? 'inputs'),
      `无法从 ${paths.map((p) => basename(p)).join('、')} 中唯一识别材料声明（含 offers/unknowns）与披露合同（含 requests/holders）；` +
        `识别到声明 ${declarations.length} 份、合同 ${contracts.length} 份`,
      'MATERIAL_ROLE',
    );
  }
  if (declarations[0] === contracts[0]) {
    throw new MaterialError(basename(declarations[0]), '同一个文件不能同时充当材料声明与披露合同', 'MATERIAL_ROLE');
  }
  return { declaration: declarations[0], contract: contracts[0] };
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function validateCase(raw, file) {
  const unknowns = raw.unknowns;
  if (!isPlainObject(unknowns) || Object.keys(unknowns).length === 0) {
    throw new MaterialError(file, 'unknowns 必须是声明事实范围的非空对象（变量 -> 离散取值数组）');
  }
  for (const [name, domain] of Object.entries(unknowns)) {
    if (!Array.isArray(domain) || domain.length === 0) {
      throw new MaterialError(file, `unknowns.${name} 必须是非空离散取值数组`);
    }
    if (domain.some((v) => typeof v !== 'number' || !Number.isFinite(v))) {
      throw new MaterialError(file, `unknowns.${name} 的取值必须是有限数值`);
    }
    if (new Set(domain).size !== domain.length) {
      throw new MaterialError(file, `unknowns.${name} 存在重复取值`);
    }
  }

  const protectedVars = requireArray(raw, 'protected', file);
  for (const name of protectedVars) {
    if (typeof name !== 'string' || !Object.prototype.hasOwnProperty.call(unknowns, name)) {
      throw new MaterialError(file, `protected 变量 ${String(name)} 必须在 unknowns 中声明`);
    }
  }
  if (new Set(protectedVars).size !== protectedVars.length) {
    throw new MaterialError(file, 'protected 中存在重复变量');
  }

  if (!isPlainObject(raw.threshold) || Object.keys(raw.threshold).length === 0) {
    throw new MaterialError(file, 'threshold 必须是 变量 -> 最低要求数值 的非空对象');
  }
  for (const [name, value] of Object.entries(raw.threshold)) {
    if (!Object.prototype.hasOwnProperty.call(unknowns, name)) {
      throw new MaterialError(file, `threshold.${name} 引用了未声明范围的变量`);
    }
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      throw new MaterialError(file, `threshold.${name} 必须是数值`);
    }
  }

  const offers = requireArray(raw, 'offers', file);
  const offerIds = new Set();
  for (const offer of offers) {
    if (!isPlainObject(offer)) throw new MaterialError(file, 'offers 每项必须是对象');
    if (typeof offer.id !== 'string' || !offer.id) {
      throw new MaterialError(file, 'offers 每项必须有非空字符串 id');
    }
    if (offerIds.has(offer.id)) throw new MaterialError(file, `offer id 重复：${offer.id}`);
    offerIds.add(offer.id);
    if (typeof offer.fact !== 'string') {
      throw new MaterialError(file, `offer ${offer.id} 缺少字符串 fact 投影`);
    }
    const constraint = parseFact(offer.fact);
    for (const name of constraint.variables) {
      if (!Object.prototype.hasOwnProperty.call(unknowns, name)) {
        throw new MaterialError(
          file,
          `offer ${offer.id} 的事实 ${offer.fact} 引用了未声明范围的变量 ${name}`,
        );
      }
    }
    if (typeof offer.cost !== 'number' || offer.cost <= 0 || !Number.isInteger(offer.cost)) {
      throw new MaterialError(file, `offer ${offer.id} 的 cost 必须是正整数容量权重`);
    }
  }

  const admittedSources = requireArray(raw, 'admittedSources', file);
  if (admittedSources.some((s) => typeof s !== 'string' || !s)) {
    throw new MaterialError(file, 'admittedSources 必须是非空字符串数组');
  }
  if (new Set(admittedSources).size !== admittedSources.length) {
    throw new MaterialError(file, 'admittedSources 存在重复来源');
  }

  if (!Number.isInteger(raw.receiptLimit) || raw.receiptLimit <= 0) {
    throw new MaterialError(file, 'receiptLimit 必须是正整数（证明包容量）');
  }

  return {
    unknowns,
    protected: [...protectedVars],
    threshold: { ...raw.threshold },
    offers: offers.map((o) => ({ ...o, constraint: parseFact(o.fact) })),
    admittedSources: [...admittedSources],
    receiptLimit: raw.receiptLimit,
  };
}

function validatePolicy(raw, file, caseData) {
  const lots = requireArray(raw, 'lots', file);
  if (lots.some((l) => typeof l !== 'string' || !l)) {
    throw new MaterialError(file, 'lots 必须是非空字符串数组');
  }
  if (new Set(lots).size !== lots.length) throw new MaterialError(file, 'lots 存在重复批次');

  if (!isPlainObject(raw.holders)) {
    throw new MaterialError(file, 'holders 必须是 接收者 -> 已持有断言 id 数组 的对象');
  }
  const holders = {};
  const offerIds = new Set(caseData.offers.map((o) => o.id));
  for (const [recipient, ids] of Object.entries(raw.holders)) {
    if (!Array.isArray(ids)) throw new MaterialError(file, `holders.${recipient} 必须是数组`);
    for (const id of ids) {
      if (typeof id !== 'string' || !offerIds.has(id)) {
        throw new MaterialError(file, `holders.${recipient} 引用了不存在的 offer ${String(id)}`);
      }
    }
    holders[recipient] = [...ids];
  }
  if (Object.keys(holders).length === 0) {
    throw new MaterialError(file, 'holders 至少声明一个授权接收者');
  }

  if (!Array.isArray(raw.requests)) throw new MaterialError(file, 'requests 必须是脚本步骤数组');
  raw.requests.forEach((request, index) => {
    if (!Array.isArray(request) || request.length < 1) {
      throw new MaterialError(file, `requests[${index}] 必须是非空数组`);
    }
    const [op, recipient, lot] = request;
    if (!['deliver', 'validate', 'revoke'].includes(op)) {
      throw new MaterialError(file, `requests[${index}] 的操作 ${String(op)} 不受支持`);
    }
    if (op === 'deliver') {
      const ids = request[3];
      if (typeof recipient !== 'string' || !holders[recipient]) {
        throw new MaterialError(file, `requests[${index}] 的接收者 ${String(recipient)} 未在 holders 授权`);
      }
      if (typeof lot !== 'string' || !lots.includes(lot)) {
        throw new MaterialError(file, `requests[${index}] 的批次 ${String(lot)} 未在 lots 声明`);
      }
      if (!Array.isArray(ids) || ids.length === 0) {
        throw new MaterialError(file, `requests[${index}] deliver 需要投影 id 数组`);
      }
      for (const id of ids) {
        if (!offerIds.has(id)) throw new MaterialError(file, `requests[${index}] 引用未知 offer ${id}`);
      }
    }
    if (op === 'validate') {
      if (typeof recipient !== 'string' || !holders[recipient]) {
        throw new MaterialError(file, `requests[${index}] 的接收者 ${String(recipient)} 未授权`);
      }
      if (typeof lot !== 'string' || !lots.includes(lot)) {
        throw new MaterialError(file, `requests[${index}] 的批次 ${String(lot)} 未声明`);
      }
    }
    if (op === 'revoke' && (typeof recipient !== 'string' || !recipient)) {
      throw new MaterialError(file, `requests[${index}] revoke 需要断言 id`);
    }
  });

  if (!isPlainObject(raw.sources)) throw new MaterialError(file, 'sources 必须是 断言 id -> 来源 的对象');
  const sources = {};
  for (const offer of caseData.offers) {
    const source = raw.sources[offer.id];
    if (typeof source !== 'string' || !source) {
      throw new MaterialError(file, `sources 缺少 offer ${offer.id} 的来源映射`);
    }
    if (!caseData.admittedSources.includes(source)) {
      throw new MaterialError(file, `offer ${offer.id} 的来源 ${source} 不在 admittedSources 中`);
    }
    sources[offer.id] = source;
  }

  if (!isPlainObject(raw.available)) {
    throw new MaterialError(file, 'available 必须是 批次 -> 该批可用断言 id 数组 的对象');
  }
  const available = {};
  for (const lot of lots) {
    const ids = raw.available[lot];
    if (!Array.isArray(ids)) throw new MaterialError(file, `available.${lot} 必须是数组`);
    for (const id of ids) {
      if (!offerIds.has(id)) throw new MaterialError(file, `available.${lot} 引用未知 offer ${id}`);
      if (!sources[id]) throw new MaterialError(file, `available.${lot} 中的 ${id} 缺少来源映射`);
    }
    available[lot] = [...ids];
  }

  return {
    lots: [...lots],
    holders,
    requests: raw.requests.map((r) => [...r]),
    sources,
    available,
  };
}

export function offerIndex(caseData) {
  return new Map(caseData.offers.map((offer) => [offer.id, offer]));
}
