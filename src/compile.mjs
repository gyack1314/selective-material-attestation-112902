// 编译入口：把本地材料声明 + 披露合同 + 接收者当前持有资料，
// 编译成采购端可离线独立验证的签名证明包。
//
// 编译时逐条执行闸门：
//   1. 接收者已授权、批次已声明；
//   2. 投影 id 存在、来源已准入、且该断言确实属于本批次可用证词
//      （缺权限/缺证词直接失败，绝不用同事实或同名的其他断言顶替）；
//   3. 证明包容量（cost 权重之和 <= receiptLimit）；
//   4. 披露限制：把接收者“能同时持有的全部资料”（旧包 + 本包候选）合看，
//      任一 protected 变量被唯一确定即剔除该候选，并记录最小锁定组合。
// 最后对入选断言逐条做来源签记，并对整个包做工厂封签。

import {
  analyzeCommitment,
  analyzeDisclosure,
  findMinimalPinningSets,
  parseFact,
  canonicalConstraint,
} from './facts.mjs';
import {
  buildTrustRegistry,
  factoryKeyPair,
  sourceKeyPair,
  signObject,
} from './trust.mjs';

export class CompileError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'CompileError';
    this.code = code;
    Object.assign(this, details);
  }
}

function toIso(now) {
  if (now instanceof Date) return now.toISOString();
  if (typeof now === 'string') return new Date(now).toISOString();
  return new Date().toISOString();
}

function normalizeHeld(holdings, offerById) {
  const seen = new Set();
  const entries = [];
  for (const raw of holdings ?? []) {
    const id = typeof raw === 'string' ? raw : raw.id;
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const offer = offerById.get(id);
    const fact = typeof raw === 'object' && raw.fact ? raw.fact : offer?.fact;
    if (!fact) throw new CompileError('UNKNOWN_HELD_ASSERTION', `接收者持有资料中的断言 ${id} 不在材料声明 offers 中`);
    entries.push({
      id,
      fact,
      constraint: parseFact(fact),
      source: typeof raw === 'object' && raw.source ? raw.source : offer?.source ?? null,
    });
  }
  return entries;
}

function auditUnion(caseData, factById, ids) {
  const constraints = ids.map((id) => factById.get(id)?.constraint).filter(Boolean);
  const disclosure = analyzeDisclosure(caseData.unknowns, caseData.protected, constraints);
  const minimalLeakSets = findMinimalPinningSets(
    caseData.unknowns,
    caseData.protected,
    factById,
    ids,
  );
  return {
    ids: [...new Set(ids)],
    safe: disclosure.safe,
    pinned: disclosure.pinned,
    possible: disclosure.possible,
    minimalLeakSets,
  };
}

/**
 * 编译一个交付证明包。
 * @returns {{ pkg: object, report: object }}
 */
export function compileProof(options) {
  const {
    caseData,
    policy,
    recipient,
    lot,
    requestedIds = [],
    holdings = null,
    supplements = [],
    now = new Date(),
    packageId,
    inputHashes = {},
    trustRegistry = null,
  } = options;

  if (!caseData || !policy) throw new CompileError('MISSING_MATERIALS', 'compileProof 需要 caseData 与 policy');
  if (typeof recipient !== 'string' || !recipient) {
    throw new CompileError('BAD_RECIPIENT', '必须指定授权接收者 recipient');
  }
  if (typeof lot !== 'string' || !lot) throw new CompileError('BAD_LOT', '必须指定批次 lot');

  if (!Object.prototype.hasOwnProperty.call(policy.holders, recipient)) {
    throw new CompileError(
      'UNAUTHORIZED_RECIPIENT',
      `接收者 ${recipient} 不在披露合同 holders 授权名单中，不能为其编译证明包`,
      { authorizedRecipients: Object.keys(policy.holders) },
    );
  }
  if (!policy.lots.includes(lot)) {
    throw new CompileError('UNKNOWN_LOT', `批次 ${lot} 未在合同 lots 中声明`, { lots: policy.lots });
  }
  if (!Array.isArray(requestedIds) || requestedIds.length === 0) {
    throw new CompileError('EMPTY_REQUEST', '交付请求至少包含一个证据投影 id');
  }

  const offerById = new Map(caseData.offers.map((offer) => [offer.id, offer]));
  // 统一的事实索引（含持有资料与全部 offers）。
  const factById = new Map();
  for (const offer of caseData.offers) {
    factById.set(offer.id, { id: offer.id, constraint: offer.constraint, fact: offer.fact });
  }

  const heldEntries = normalizeHeld(
    holdings ?? policy.holders[recipient]?.map((id) => ({ id })) ?? [],
    offerById,
  );
  for (const held of heldEntries) {
    if (!factById.has(held.id)) {
      factById.set(held.id, { id: held.id, constraint: held.constraint, fact: held.fact });
    }
  }
  const heldIds = heldEntries.map((h) => h.id);

  const availability = new Set([...(policy.available[lot] ?? []), ...supplements]);
  const budget = caseData.receiptLimit;
  const issuedAt = toIso(now);
  const resolvedPackageId =
    packageId ?? `pkg-${recipient}-${lot}-${issuedAt.replace(/[:.]/g, '-')}`;

  const decisions = [];
  const included = [];
  const excluded = [];
  let usedCost = 0;

  for (const requestedId of requestedIds) {
    const offer = offerById.get(requestedId);
    if (!offer) {
      throw new CompileError(
        'UNKNOWN_ASSERTION',
        `请求的证据投影 ${requestedId} 不在材料声明 offers 中，不能编译`,
        { requestedId },
      );
    }
    const source = policy.sources[requestedId];
    if (!source) {
      throw new CompileError('UNMAPPED_SOURCE', `断言 ${requestedId} 缺少 sources 来源映射`, { requestedId });
    }
    if (!caseData.admittedSources.includes(source)) {
      throw new CompileError(
        'SOURCE_NOT_ADMITTED',
        `断言 ${requestedId} 的来源 ${source} 不在 admittedSources ${JSON.stringify(caseData.admittedSources)} 中`,
        { requestedId, source },
      );
    }
    if (!availability.has(requestedId)) {
      const sameProjection = caseData.offers
        .filter((o) => o.fact === offer.fact && o.id !== requestedId)
        .map((o) => ({ id: o.id, source: policy.sources[o.id] ?? null, lotAvailable: (policy.available[lot] ?? []).includes(o.id) }));
      throw new CompileError(
        'EVIDENCE_NOT_AVAILABLE_FOR_LOT',
        `断言 ${requestedId} 不属于批次 ${lot} 的可用证词（available.${lot}=${JSON.stringify(policy.available[lot] ?? [])}）；` +
          '缺有效证词的批次不得以同名/同事实断言顶替',
        {
          requestedId,
          lot,
          availableIds: policy.available[lot] ?? [],
          supplements: [...supplements],
          sameProjectionCandidates: sameProjection,
        },
      );
    }

    // 容量闸门：receiptLimit 同时是回执条数上限与 cost 权重预算
    // （资料校验保证 cost 为正整数，权重约束通常更紧；两条都显式检查）。
    if (included.length >= budget) {
      const decision = {
        id: requestedId,
        action: 'excluded',
        reason: 'capacity',
        detail: `证明包容量 ${budget} 条回执已满（当前 ${included.length} 条），不能再收录 ${requestedId}`,
        cost: offer.cost,
      };
      decisions.push(decision);
      excluded.push({ ...decision, source, fact: offer.fact });
      continue;
    }
    if (usedCost + offer.cost > budget) {
      const decision = {
        id: requestedId,
        action: 'excluded',
        reason: 'capacity',
        detail: `容量权重预算 ${budget}：已用 ${usedCost}，本项权重 ${offer.cost}，加入后 ${usedCost + offer.cost} 超限`,
        cost: offer.cost,
      };
      decisions.push(decision);
      excluded.push({ ...decision, source, fact: offer.fact });
      continue;
    }

    // 合看判定：接收者旧持有 + 已入选 + 当前候选。
    const candidateUnionIds = [...heldIds, ...included.map((i) => i.id), requestedId];
    const candidateAudit = auditUnion(caseData, factById, candidateUnionIds);
    if (!candidateAudit.safe) {
      const triggers = candidateAudit.minimalLeakSets.filter((leak) => leak.ids.includes(requestedId));
      const pinnedText = Object.entries(candidateAudit.pinned)
        .map(([name, value]) => `protected.${name}=${value}`)
        .join('、');
      const decision = {
        id: requestedId,
        action: 'excluded',
        reason: 'privacy-leak',
        detail:
          `与接收者可同时持有的资料合看后，保护项被唯一确定（${pinnedText}）；` +
          `极小锁定组合：${triggers.map((t) => `{${t.ids.join(' + ')}}`).join('；') || '见隐私审计'}`,
        pinned: candidateAudit.pinned,
        minimalLeakSets: candidateAudit.minimalLeakSets,
        cost: offer.cost,
      };
      decisions.push(decision);
      excluded.push({ ...decision, source, fact: offer.fact });
      continue;
    }

    const decision = {
      id: requestedId,
      action: 'included',
      reason: 'accepted',
      detail: `来源 ${source} 已准入；容量 ${usedCost + offer.cost}/${budget}；合看未唯一确定保护项`,
      source,
      fact: offer.fact,
      cost: offer.cost,
    };
    decisions.push(decision);
    included.push({ id: requestedId, offer, source, cost: offer.cost });
    usedCost += offer.cost;
  }

  // 对“完整请求集合”和“实际放行集合”分别做合看审计，让检验员看清披露限制。
  const requestedUnionAudit = auditUnion(caseData, factById, [...heldIds, ...requestedIds]);
  const releasedUnionAudit = auditUnion(caseData, factById, [...heldIds, ...included.map((i) => i.id)]);

  // 交付承诺分类（只依据本包入选的有效投影；编译时这些签记均为新签发）。
  const includedConstraints = included.map((i) => i.offer.constraint);
  const commitments = Object.entries(caseData.threshold).map(([variable, threshold]) =>
    analyzeCommitment(caseData.unknowns, includedConstraints, variable, threshold),
  );
  const deliveryReady = commitments.every((c) => c.sufficient);

  const registry = trustRegistry ?? buildTrustRegistry(caseData.admittedSources);
  const factory = factoryKeyPair(options.factoryId ?? 'parts-factory');

  // 逐条来源签记（source-assertion）。
  const assertions = included.map(({ id, offer, source }) => {
    const keyPair = sourceKeyPair(source);
    const token = {
      format: 'source-assertion/v1',
      assertionId: id,
      lot,
      source,
      projection: offer.fact,
      constraint: canonicalConstraint(offer.constraint),
      cost: offer.cost,
      issuedAt,
      sourcePublicKey: keyPair.publicJwk,
    };
    token.signature = signObject(token, keyPair.privateKey);
    return token;
  });

  const pkg = {
    format: 'material-proof-package/v1',
    packageId: resolvedPackageId,
    factory: { id: factory.sourceId, publicKey: factory.publicJwk },
    recipient,
    lot,
    issuedAt,
    commitments: Object.entries(caseData.threshold).map(([variable, threshold]) => ({
      variable,
      op: '>=',
      threshold,
    })),
    declaration: {
      unknowns: structuredClone(caseData.unknowns),
      protected: [...caseData.protected],
      threshold: { ...caseData.threshold },
      sourceHashes: { ...inputHashes },
    },
    contract: {
      admittedSources: [...caseData.admittedSources],
      receiptLimit: budget,
    },
    assertions,
  };
  pkg.packageSignature = signObject(pkg, factory.privateKey);

  const report = {
    format: 'compile-report/v1',
    packageId: resolvedPackageId,
    issuedAt,
    recipient,
    lot,
    requestedIds: [...requestedIds],
    heldIds,
    supplements: [...supplements],
    capacity: {
      budget,
      usedCost,
      remainingCost: budget - usedCost,
      receiptCount: included.length,
      costWeights: included.map((i) => ({ id: i.id, cost: i.cost })),
    },
    decisions,
    included: included.map((i) => ({
      id: i.id,
      source: i.source,
      fact: i.offer.fact,
      constraint: canonicalConstraint(i.offer.constraint),
      cost: i.cost,
    })),
    excluded: excluded.map((e) => ({
      id: e.id,
      reason: e.reason,
      detail: e.detail,
      source: e.source ?? null,
      fact: e.fact ?? null,
      pinned: e.pinned ?? null,
      minimalLeakSets: e.minimalLeakSets ?? null,
      cost: e.cost ?? null,
    })),
    commitments,
    deliveryReady,
    privacy: {
      requestedUnion: requestedUnionAudit,
      releasedUnion: releasedUnionAudit,
    },
    packageFile: null,
  };

  return { pkg, report, registry };
}
