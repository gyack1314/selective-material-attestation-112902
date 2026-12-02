// 采购端离线查验：只依赖包内声明、签名公钥与本地撤回通知/持有资料。
// 输出每条断言的当前采信状态、承诺分类、保护项合看结论，以及跨包的产品可验范围。

import { analyzeCommitment, analyzeDisclosure, constraintKey, parseFact } from './facts.mjs';
import { verifyObjectSignature, jwkToPublicKey, publicKeyMatchesJwk } from './trust.mjs';

export class VerifyError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'VerifyError';
    this.code = code;
    Object.assign(this, details);
  }
}

function asArray(value) {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}

/**
 * 校验一份撤回通知：签名必须由被撤断言的同一来源作出。
 * 返回 { notice, valid, reason }。
 */
export function verifyRevocationNotice(notice, trustedRegistry = null) {
  if (!notice || notice.format !== 'revocation-notice/v1') {
    return { notice: notice ?? null, valid: false, reason: '格式不是 revocation-notice/v1' };
  }
  const jwk = notice.signerPublicKey;
  let keyObject = null;
  if (jwk) {
    try {
      keyObject = jwkToPublicKey(jwk);
    } catch {
      return { notice, valid: false, reason: '撤回通知公钥非法' };
    }
  } else if (trustedRegistry?.sources?.[notice.source]?.publicKey) {
    keyObject = jwkToPublicKey(trustedRegistry.sources[notice.source].publicKey);
  } else {
    return { notice, valid: false, reason: `缺少来源 ${notice.source} 的可验证公钥` };
  }
  const signatureValid = verifyObjectSignature(notice, 'signature', keyObject);
  if (!signatureValid) return { notice, valid: false, reason: '撤回通知签名无效' };
  if (trustedRegistry?.sources?.[notice.source]?.publicKey) {
    const pinned = jwkToPublicKey(trustedRegistry.sources[notice.source].publicKey);
    if (!publicKeyMatchesJwk(pinned, jwk)) {
      return { notice, valid: false, reason: '撤回通知公钥与可信注册表不一致' };
    }
  }
  if (typeof notice.targetAssertionId !== 'string' || !notice.targetAssertionId) {
    return { notice, valid: false, reason: '撤回通知缺少 targetAssertionId' };
  }
  if (typeof notice.source !== 'string' || !notice.source) {
    return { notice, valid: false, reason: '撤回通知缺少来源 source' };
  }
  return { notice, valid: true, reason: null };
}

function findEffectiveRevocation(assertion, revocationChecks) {
  for (const check of revocationChecks) {
    if (!check.valid) continue;
    const notice = check.notice;
    if (notice.targetAssertionId !== assertion.assertionId) continue;
    if (notice.source !== assertion.source) continue;
    if (notice.targetLot && notice.targetLot !== assertion.lot) continue;
    return notice;
  }
  return null;
}

function normalizeHoldings(holdings) {
  return asArray(holdings).map((entry) =>
    typeof entry === 'string' ? { id: entry } : entry,
  );
}

/**
 * 独立验证单个证明包。
 * @param {object} pkg 证明包对象
 * @param {object} opts
 * @param {object} opts.trustedRegistry 可选的可信公钥注册表（钉扎包内公钥）
 * @param {Array}  opts.revocations 撤回通知数组
 * @param {Array}  opts.holdings 接收者在包之外仍持有的资料 [{id,fact}] 或 id 字符串
 * @param {string|Date} opts.now 查验时间（仅记录，不做有效期判断）
 */
export function verifyPackage(pkg, options = {}) {
  if (!pkg || typeof pkg !== 'object') throw new VerifyError('BAD_PACKAGE', '证明包不是对象');
  if (pkg.format !== 'material-proof-package/v1') {
    throw new VerifyError('BAD_PACKAGE_FORMAT', `无法识别的证明包格式：${String(pkg.format)}`);
  }
  const { trustedRegistry = null, revocations = [], holdings = [], now = new Date() } = options;
  const checkedAt = now instanceof Date ? now.toISOString() : new Date(now).toISOString();

  // 1) 整包封签（工厂键）。
  let packageSignatureValid = false;
  let packageKeyPinned = true;
  if (pkg.factory?.publicKey) {
    try {
      packageSignatureValid = verifyObjectSignature(
        pkg,
        'packageSignature',
        jwkToPublicKey(pkg.factory.publicKey),
      );
    } catch {
      packageSignatureValid = false;
    }
    if (trustedRegistry?.factory?.publicKey) {
      const pinned = jwkToPublicKey(trustedRegistry.factory.publicKey);
      packageKeyPinned = publicKeyMatchesJwk(pinned, pkg.factory.publicKey);
    }
  }

  // 2) 撤回通知先验签。
  const revocationChecks = asArray(revocations).map((notice) =>
    verifyRevocationNotice(notice, trustedRegistry),
  );
  const invalidNotices = revocationChecks
    .filter((c) => !c.valid)
    .map((c) => ({ revocationId: c.notice?.revocationId ?? null, reason: c.reason }));

  // 3) 逐条断言查验。
  const assertionReports = (pkg.assertions ?? []).map((assertion) => {
    let signatureValid = false;
    let keyPinned = true;
    try {
      signatureValid = verifyObjectSignature(
        assertion,
        'signature',
        jwkToPublicKey(assertion.sourcePublicKey),
      );
    } catch {
      signatureValid = false;
    }
    if (trustedRegistry?.sources?.[assertion.source]?.publicKey) {
      const pinned = jwkToPublicKey(trustedRegistry.sources[assertion.source].publicKey);
      keyPinned = publicKeyMatchesJwk(pinned, assertion.sourcePublicKey);
    }
    const sourceAdmitted =
      (pkg.contract?.admittedSources ?? []).includes(assertion.source) ||
      (trustedRegistry?.admittedSources ?? []).includes(assertion.source);
    const lotBound = assertion.lot === pkg.lot;
    const revocation = findEffectiveRevocation(assertion, revocationChecks);

    let state;
    let reason = null;
    if (!signatureValid) {
      state = 'invalid-signature';
      reason = '来源签记验证失败，证据可能被篡改';
    } else if (!keyPinned) {
      state = 'key-mismatch';
      reason = '断言公钥与可信来源注册表不一致';
    } else if (!sourceAdmitted) {
      state = 'source-not-admitted';
      reason = `来源 ${assertion.source} 不在准入名单`;
    } else if (!lotBound) {
      state = 'lot-mismatch';
      reason = `断言批次 ${assertion.lot} 与包批次 ${pkg.lot} 不一致`;
    } else if (revocation) {
      state = 'revoked';
      reason = `该断言已被来源撤回（${revocation.revocationId}），当前不再采信`;
    } else {
      state = 'valid';
    }

    let constraint = assertion.constraint;
    try {
      constraint = assertion.constraint ?? parseFact(assertion.projection);
    } catch {
      constraint = null;
    }

    return {
      assertionId: assertion.assertionId,
      source: assertion.source,
      lot: assertion.lot,
      projection: assertion.projection,
      constraint,
      constraintKey: constraint ? constraintKey(constraint) : null,
      issuedAt: assertion.issuedAt ?? null,
      state,
      usableForCurrentProof: state === 'valid',
      signatureValid,
      keyPinned,
      sourceAdmitted,
      lotBound,
      revocationId: revocation?.revocationId ?? null,
      revocationReason: revocation?.reason ?? null,
      reason,
      packageId: pkg.packageId,
    };
  });

  // 4) 当前可采信事实 -> 承诺分类。
  const validConstraints = assertionReports
    .filter((r) => r.state === 'valid' && r.constraint)
    .map((r) => r.constraint);
  const commitments = (pkg.commitments ?? []).map((commitment) =>
    analyzeCommitment(
      pkg.declaration.unknowns,
      validConstraints,
      commitment.variable,
      commitment.threshold,
    ),
  );
  const commitmentsProven = commitments.every((c) => c.sufficient);

  // 5) 隐私合看：接收者持有的全部资料（含已撤回内容——撤回不等于忘记）
  //    加上本包内全部断言投影（无论当前是否仍采信）。
  const held = normalizeHoldings(holdings);
  const heldConstraints = [];
  const heldFacts = [];
  for (const entry of held) {
    const fact = entry.fact ?? entry.projection;
    if (!fact) continue;
    try {
      const constraint = parseFact(fact);
      heldConstraints.push(constraint);
      heldFacts.push({ id: entry.id, fact, constraintKey: constraintKey(constraint) });
    } catch {
      // 持有资料无法解析时不参与求解，但在报告中保留。
      heldFacts.push({ id: entry.id, fact, parseError: true });
    }
  }
  const packageContentConstraints = assertionReports
    .filter((r) => r.constraint)
    .map((r) => r.constraint);
  const disclosure = analyzeDisclosure(
    pkg.declaration.unknowns,
    pkg.declaration.protected ?? [],
    [...heldConstraints, ...packageContentConstraints],
  );

  const packageAuthentic = packageSignatureValid && packageKeyPinned;
  const deliveryCredential =
    packageAuthentic &&
    assertionReports.every((r) => r.state !== 'invalid-signature' && r.state !== 'key-mismatch') &&
    commitmentsProven;

  return {
    format: 'verify-report/v1',
    checkedAt,
    packageId: pkg.packageId,
    recipient: pkg.recipient,
    lot: pkg.lot,
    packageFormat: pkg.format,
    packageSignatureValid,
    packageKeyPinned,
    packageAuthentic,
    assertions: assertionReports,
    invalidRevocationNotices: invalidNotices,
    heldFacts,
    commitments,
    commitmentsProven,
    disclosure: {
      safe: disclosure.safe,
      pinned: disclosure.pinned,
      possible: disclosure.possible,
      worldCount: disclosure.worldCount,
      note: '合看范围 = 接收者包外持有资料 + 本包全部投影（撤回内容仍为接收者所知）',
    },
    deliveryCredential,
    verdict: !packageAuthentic
      ? 'package-tampered'
      : commitmentsProven
        ? disclosure.safe
          ? 'deliverable-and-disclosure-safe'
          : 'proof-ok-but-disclosure-leak'
        : 'commitment-unproven',
  };
}

/**
 * 跨包聚合：采购端对“某接收者 × 某产品批次”手里所有证明包做一次重新查验，
 * 回答“现在还能用哪些投影、承诺是否仍可推出、披露边界如何”。
 */
export function evaluateScope({ recipient, lot, packages = [], holdings = [], revocations = [], trustedRegistry = null, now = new Date() }) {
  if (!recipient || !lot) throw new VerifyError('BAD_SCOPE', 'evaluateScope 需要 recipient 与 lot');
  const packageReports = [];
  const allAssertionReports = [];

  for (const pkg of packages) {
    if (pkg.recipient !== recipient || pkg.lot !== lot) continue;
    const report = verifyPackage(pkg, { trustedRegistry, revocations, holdings, now });
    packageReports.push({
      packageId: report.packageId,
      issuedAt: pkg.issuedAt ?? null,
      packageAuthentic: report.packageAuthentic,
      packageSignatureValid: report.packageSignatureValid,
      verdict: report.verdict,
      assertionCount: report.assertions.length,
      validCount: report.assertions.filter((a) => a.state === 'valid').length,
      revokedCount: report.assertions.filter((a) => a.state === 'revoked').length,
    });
    for (const assertion of report.assertions) {
      allAssertionReports.push(assertion);
    }
  }

  // 同一 assertionId 可能出现在多个包：以最新包状态为准（保留全部出处）。
  const byId = new Map();
  for (const assertion of allAssertionReports) {
    const existing = byId.get(assertion.assertionId);
    if (!existing || assertion.packageId > existing.packageId) {
      byId.set(assertion.assertionId, assertion);
    }
  }
  const assertions = [...byId.values()];

  const scopePkg = packages.find((p) => p.recipient === recipient && p.lot === lot) ?? packages[0];
  const declaration = scopePkg?.declaration;
  const unknowns = declaration?.unknowns ?? {};
  const protectedVars = declaration?.protected ?? [];
  const commitmentDefs = scopePkg?.commitments ?? [];

  const validConstraints = assertions.filter((a) => a.state === 'valid' && a.constraint).map((a) => a.constraint);
  const commitments = commitmentDefs.map((c) =>
    analyzeCommitment(unknowns, validConstraints, c.variable, c.threshold),
  );

  // 依据分组：相同规范化投影、不同断言 id/来源 => 替代依据；同组内当前有效的即为可依托基础。
  const groups = new Map();
  for (const a of assertions) {
    if (!a.constraintKey) continue;
    if (!groups.has(a.constraintKey)) {
      groups.set(a.constraintKey, {
        constraintKey: a.constraintKey,
        projection: a.projection,
        members: [],
      });
    }
    groups.get(a.constraintKey).members.push({
      assertionId: a.assertionId,
      source: a.source,
      packageId: a.packageId,
      state: a.state,
      usable: a.usableForCurrentProof,
      revocationId: a.revocationId,
    });
  }
  const basisGroups = [...groups.values()].map((group) => {
    const sources = [...new Set(group.members.map((m) => m.source))];
    const validMembers = group.members.filter((m) => m.usable);
    const kind =
      validMembers.length === 0
        ? 'none-valid'
        : sources.length > 1 || group.members.length > 1
          ? validMembers.some((m) => group.members.some((other) => other.assertionId !== m.assertionId && other.state === 'revoked'))
            ? 'alternative-after-revocation'
            : 'independent-alternatives'
          : 'single-basis';
    return {
      ...group,
      sources,
      validAssertionIds: validMembers.map((m) => m.assertionId),
      kind,
    };
  });

  // 隐私合看：所有包内全部投影 + 包外持有。
  const heldConstraints = normalizeHoldings(holdings)
    .map((entry) => {
      const fact = entry.fact ?? entry.projection;
      try {
        return fact ? parseFact(fact) : null;
      } catch {
        return null;
      }
    })
    .filter(Boolean);
  const allContentConstraints = [...heldConstraints, ...assertions.filter((a) => a.constraint).map((a) => a.constraint)];
  const disclosure = analyzeDisclosure(unknowns, protectedVars, allContentConstraints);

  const proven = commitments.every((c) => c.sufficient);
  const anyTampered = packageReports.some((p) => !p.packageAuthentic) ||
    assertions.some((a) => ['invalid-signature', 'key-mismatch'].includes(a.state));
  const currentCredential = !anyTampered && proven && disclosure.safe;

  const affectedCommitments = currentCredential
    ? []
    : commitmentDefs.map((c) => `${recipient}@${lot}: ${c.variable}${c.op ?? '>='}${c.threshold}`);

  return {
    format: 'scope-report/v1',
    checkedAt: now instanceof Date ? now.toISOString() : new Date(now).toISOString(),
    recipient,
    lot,
    packageCount: packageReports.length,
    packages: packageReports,
    assertions,
    basisGroups,
    commitments,
    commitmentsProven: proven,
    disclosure: {
      safe: disclosure.safe,
      pinned: disclosure.pinned,
      possible: disclosure.possible,
      worldCount: disclosure.worldCount,
    },
    currentCredential,
    affectedCommitments,
    summary: summarizeScope({ currentCredential, proven, disclosure, assertions }),
  };
}

function summarizeScope({ currentCredential, proven, disclosure, assertions }) {
  const valid = assertions.filter((a) => a.state === 'valid').map((a) => a.assertionId);
  const revoked = assertions.filter((a) => a.state === 'revoked').map((a) => a.assertionId);
  if (!proven) {
    return `批次证据已不能推出交付承诺（当前有效投影：${valid.join('、') || '无'}；已撤回：${revoked.join('、') || '无'}）；仅限制该接收者×批次的承诺，旧验收留存历史依据。`;
  }
  if (!disclosure.safe) {
    return `承诺仍可推出，但合看会唯一确定保护项 ${JSON.stringify(disclosure.pinned)}，披露边界已被突破。`;
  }
  return `交付承诺当前可由 ${valid.join('、')} 独立验证，且合看未唯一确定保护项（已撤回 ${revoked.join('、') || '无'}）。`;
}
