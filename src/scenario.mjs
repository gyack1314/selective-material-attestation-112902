// 合成演练脚本：
// - runSeededScenario：原样执行 inputs/policy.json 的 requests 脚本
//   （交付 A/B -> 查验 A -> 撤回 range -> 再查 A -> 查 B）。
// - runInspectorDemo：在同一套引擎上补上演交、补交复测、二次撤回与
//   “充分证明丧失 / 旧验收留存 / 仅限制受影响承诺”的完整检验员走查。

import { rm, readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { createRunContext } from './runner.mjs';
import { writeReport, readAcceptanceLedger } from './store.mjs';
import {
  formatCompileReport,
  formatVerifyReport,
  formatScopeReport,
  formatAcceptance,
  formatRevocation,
  title,
} from './format.mjs';

async function cleanDir(runDir) {
  await rm(runDir, { recursive: true, force: true });
}

function compactCompile(result) {
  return {
    packageId: result.packageId,
    included: result.report.included.map((i) => i.id),
    excluded: result.report.excluded.map((e) => ({ id: e.id, reason: e.reason, detail: e.detail })),
    capacity: result.report.capacity,
    deliveryReady: result.report.deliveryReady,
    commitments: result.report.commitments.map((c) => ({
      variable: c.variable,
      status: c.status,
      possible: c.possible,
    })),
    requestedUnionSafe: result.report.privacy.requestedUnion.safe,
    requestedUnionPinned: result.report.privacy.requestedUnion.pinned,
    releasedUnionSafe: result.report.privacy.releasedUnion.safe,
    releasedUnionPinned: result.report.privacy.releasedUnion.pinned,
    acceptanceId: result.acceptance?.acceptanceId ?? null,
    acceptanceCredential: result.acceptance?.deliveryCredentialAtAcceptance ?? null,
  };
}

function compactVerify(result) {
  return {
    packageId: result.pkg.packageId,
    verdict: result.report.verdict,
    deliveryCredential: result.report.deliveryCredential,
    assertions: result.report.assertions.map((a) => ({
      id: a.assertionId,
      source: a.source,
      state: a.state,
      usable: a.usableForCurrentProof,
      revocationId: a.revocationId,
    })),
    commitments: result.report.commitments.map((c) => ({
      variable: c.variable,
      status: c.status,
      possible: c.possible,
      sufficient: c.sufficient,
    })),
    disclosureSafe: result.report.disclosure.safe,
    disclosurePinned: result.report.disclosure.pinned,
  };
}

function compactScope(result) {
  const s = result.scope;
  return {
    recipient: s.recipient,
    lot: s.lot,
    packageCount: s.packageCount,
    assertions: s.assertions.map((a) => ({
      id: a.assertionId,
      source: a.source,
      state: a.state,
      usable: a.usableForCurrentProof,
      revocationId: a.revocationId,
      packageId: a.packageId,
    })),
    basisGroups: s.basisGroups.map((g) => ({
      projection: g.projection,
      kind: g.kind,
      validAssertionIds: g.validAssertionIds,
      sources: g.sources,
    })),
    commitments: s.commitments.map((c) => ({
      variable: c.variable,
      status: c.status,
      possible: c.possible,
      sufficient: c.sufficient,
    })),
    disclosureSafe: s.disclosure.safe,
    disclosurePinned: s.disclosure.pinned,
    currentCredential: s.currentCredential,
    affectedCommitments: s.affectedCommitments,
    summary: s.summary,
  };
}

/**
 * 执行 policy.requests 原脚本。
 */
export async function runSeededScenario({ caseData, policy, inputHashes = {}, runDir = 'build/scenario', clean = true }) {
  if (clean) await cleanDir(runDir);
  const ctx = await createRunContext({ runDir, caseData, policy, inputHashes });
  const transcriptSteps = [];

  for (let index = 0; index < policy.requests.length; index += 1) {
    const request = policy.requests[index];
    const [op] = request;
    if (op === 'deliver') {
      const [, recipient, lot, ids] = request;
      const result = await ctx.deliver({ recipient, lot, ids });
      const output = [
        formatCompileReport(result.report),
        formatVerifyReport(result.verifyReport),
        formatAcceptance(result.acceptance),
      ].join('\n');
      transcriptSteps.push({
        index,
        op,
        label: `交付编译 ${recipient} × ${lot} 请求 [${ids.join(', ')}]`,
        request,
        output,
        data: { kind: 'deliver', ...compactCompile(result), verify: compactVerify({ pkg: result.pkg, report: result.verifyReport }) },
      });
    } else if (op === 'validate') {
      const [, recipient, lot] = request;
      const result = await ctx.validate({ recipient, lot });
      transcriptSteps.push({
        index,
        op,
        label: `离线查验 ${recipient} × ${lot} 最近证明包`,
        request,
        output: formatVerifyReport(result.report),
        data: { kind: 'validate', ...compactVerify(result) },
      });
    } else if (op === 'revoke') {
      const assertionId = request[1];
      const result = await ctx.revoke({ assertionId, reason: 'policy.requests 撤回通知' });
      transcriptSteps.push({
        index,
        op,
        label: `撤回断言 ${assertionId}（来源 ${policy.sources[assertionId]}）`,
        request,
        output: formatRevocation(result.notice),
        data: {
          kind: 'revoke',
          revocationId: result.notice.revocationId,
          assertionId,
          source: result.notice.source,
          signatureValid: true,
        },
      });
    }
  }

  const transcript = {
    format: 'scenario-transcript/v1',
    scenario: 'seeded-policy-requests',
    runDir,
    startedAt: new Date().toISOString(),
    stepCount: transcriptSteps.length,
    steps: transcriptSteps.map(({ output, ...rest }) => rest),
  };
  const transcriptFile = await writeReport(ctx.paths, 'seeded-scenario-transcript', transcript);
  // 同时保存含可读输出的完整版本，方便检验员直接阅读。
  await writeReport(ctx.paths, 'seeded-scenario-transcript-readable', {
    ...transcript,
    steps: transcriptSteps,
  });

  return { runDir, ctx, steps: transcriptSteps, transcript, transcriptFile };
}

/**
 * 完整检验员走查：补交 + 撤回 + 重新查一项产品的可验范围。
 */
export async function runInspectorDemo({ caseData, policy, inputHashes = {}, runDir = 'build/demo', clean = true }) {
  if (clean) await cleanDir(runDir);
  const ctx = await createRunContext({ runDir, caseData, policy, inputHashes });
  const phases = [];
  const add = (phase, titleText, output, data = {}) => {
    phases.push({ phase, title: titleText, output, data });
  };

  add(
    '0-overview',
    '合成资料与合同',
    [
      title('检验员走查：再生料比例证明的披露边界与撤回韧性'),
      `  材料声明：变量范围 ${Object.entries(caseData.unknowns).map(([k, v]) => `${k}∈{${v.join(',')}}`).join('；')}`,
      `  保护项：${caseData.protected.join('、')}；交付阈值：${Object.entries(caseData.threshold).map(([k, v]) => `${k}>=${v}`).join('，')}`,
      `  准入第三方来源：${caseData.admittedSources.join('、')}；证明包容量预算 receiptLimit=${caseData.receiptLimit}（按断言 cost 权重计）`,
      `  合同接收者：${Object.keys(policy.holders).join('、')}；批次：${policy.lots.join('、')}`,
      `  关键背景：buyerA 旧包已持有断言 r（“${caseData.offers.find((o) => o.id === 'r').fact}”），buyerB 无旧持有。`,
    ].join('\n'),
    {
      unknowns: caseData.unknowns,
      protected: caseData.protected,
      threshold: caseData.threshold,
      admittedSources: caseData.admittedSources,
      receiptLimit: caseData.receiptLimit,
      holders: policy.holders,
    },
  );

  // 阶段 1：buyerA 的初次交付请求（含看似安全的 storage）。
  const deliverA = await ctx.deliver({
    recipient: 'buyerA',
    lot: 'L1',
    ids: ['storage', 'range', 'other'],
    acceptanceNote: 'buyerA L1 初次交付验收（编译器披露闸门后）',
  });
  add(
    '1-deliver-a',
    '初次编译 buyerA × L1：三份请求投影 vs 旧包 r 的合看风险',
    [
      formatCompileReport(deliverA.report),
      formatVerifyReport(deliverA.verifyReport),
      formatAcceptance(deliverA.acceptance),
      '\n  检验员观察：storage（recycled=3，精确结论）单独看很安全，',
      '  但与 buyerA 旧包中的 r（binder+recycled=7）合看后，binder 被唯一确定为 4；',
      '  编译器据此剔除 storage，只放行 range@lab1 与 other@lab2 两份同投影、独立来源的最低量证据。',
    ].join('\n'),
    { kind: 'deliver-a', ...compactCompile(deliverA), verify: compactVerify({ pkg: deliverA.pkg, report: deliverA.verifyReport }) },
  );

  // 阶段 2：buyerB。
  const deliverB = await ctx.deliver({
    recipient: 'buyerB',
    lot: 'L2',
    ids: ['storage'],
    acceptanceNote: 'buyerB L2 初次交付验收',
  });
  add(
    '2-deliver-b',
    '初次编译 buyerB × L2：无旧持有，storage 给出精确结论',
    [
      formatCompileReport(deliverB.report),
      formatVerifyReport(deliverB.verifyReport),
      formatAcceptance(deliverB.acceptance),
      '\n  检验员观察：buyerB 手里没有旧配方关联资料，recycled=3 把承诺钉成精确结论，',
      '  而 binder 仍可取 {2,3,4,5}，保护项不可辨认。',
    ].join('\n'),
    { kind: 'deliver-b', ...compactCompile(deliverB), verify: compactVerify({ pkg: deliverB.pkg, report: deliverB.verifyReport }) },
  );

  // 阶段 3：撤回 range（lab1）。
  const revokeRange = await ctx.revoke({
    assertionId: 'range',
    reason: 'lab1 撤回 range 比例区间证词（合成撤回通知）',
  });
  add(
    '3-revoke-range',
    '收到撤回通知：range@lab1 被撤回',
    formatRevocation(revokeRange.notice),
    { kind: 'revoke-range', ...{ revocationId: revokeRange.notice.revocationId } },
  );

  // 阶段 4：重新查 buyerA × L1 的可验范围。
  const scopeAAfterRevoke = await ctx.checkScope({ recipient: 'buyerA', lot: 'L1' });
  add(
    '4-recheck-a-after-range-revoke',
    '重新查验 buyerA × L1：区分被撤回的原样证据与仍有效的独立替代依据',
    [
      formatScopeReport(scopeAAfterRevoke.scope),
      '\n  检验员观察：range 标记为“已撤回”，不再作为当前采信基础；',
      '  同投影的 other 由独立来源 lab2 签记、签名与准入均有效，构成替代依据，承诺仍以“仅能证最低量”成立。',
      '  初次验收记录 acc-buyerA-L1-001 原样保留，其当时依据含 range 与 other。',
    ].join('\n'),
    { kind: 'scope-a-after-revoke', ...compactScope(scopeAAfterRevoke) },
  );

  // 阶段 5：补交 retested 并编译补充包。
  await ctx.supplement({ lot: 'L1', ids: ['retested'] });
  const deliverSupplement = await ctx.deliver({
    recipient: 'buyerA',
    lot: 'L1',
    ids: ['retested'],
    supplements: ['retested'],
    acceptanceNote: '补交 lab2 复测断言 retested 的补充证明包',
  });
  const scopeAAfterSupplement = await ctx.checkScope({ recipient: 'buyerA', lot: 'L1' });
  add(
    '5-supplement-retested',
    '采购端补交：lab2 复测 retested 入批并重新合看',
    [
      formatCompileReport(deliverSupplement.report),
      formatVerifyReport(deliverSupplement.verifyReport),
      formatAcceptance(deliverSupplement.acceptance),
      formatScopeReport(scopeAAfterSupplement.scope),
      '\n  检验员观察：补交是显式的批次可用叠加（supplements），引擎不会用 retested 去“顶替”任何被撤回断言；',
      '  重新合看范围 = 旧 r + P1(range,other) + P3(retested)，保护项仍不唯一；',
      '  当前有效依据为 other 与 retested（均为 lab2 独立证词），承诺继续可交付。',
    ].join('\n'),
    {
      kind: 'supplement',
      compile: compactCompile(deliverSupplement),
      scope: compactScope(scopeAAfterSupplement),
    },
  );

  // 阶段 6：撤回 lab2 的两份依据，制造“充分证明真正丧失”。
  const revokeOther = await ctx.revoke({ assertionId: 'other', reason: 'lab2 撤回 other 证词' });
  const revokeRetested = await ctx.revoke({ assertionId: 'retested', reason: 'lab2 撤回 retested 复测证词' });
  const scopeALost = await ctx.checkScope({ recipient: 'buyerA', lot: 'L1' });
  add(
    '6-revoke-all-a-bases',
    '二次撤回：other 与 retested 也被撤回 → L1 充分证明丧失',
    [
      formatRevocation(revokeOther.notice),
      formatRevocation(revokeRetested.notice),
      formatScopeReport(scopeALost.scope),
      '\n  检验员观察：buyerA×L1 手里全部投影（range/other/retested）当前均不可采信，',
      '  承诺回到“确实未证”，当前可交货凭据不成立；影响范围被精确限制在 buyerA@L1 这一条承诺。',
    ].join('\n'),
    {
      kind: 'scope-a-lost',
      revocations: [revokeOther.notice.revocationId, revokeRetested.notice.revocationId],
      ...compactScope(scopeALost),
    },
  );

  // 阶段 7：查 buyerB × L2 是否受牵连。
  const scopeB = await ctx.checkScope({ recipient: 'buyerB', lot: 'L2' });
  add(
    '7-recheck-b-unaffected',
    '对照查验 buyerB × L2：另一批次/接收者不受影响',
    [
      formatScopeReport(scopeB.scope),
      '\n  检验员观察：buyerB×L2 的 storage@lab1 始终有效，recycled=3 为精确结论；',
      '  撤回只针对 L1 的断言，验收与交付互不连坐。',
    ].join('\n'),
    { kind: 'scope-b', ...compactScope(scopeB) },
  );

  // 阶段 8：台账留存核对。
  const ledger = await readAcceptanceLedger(ctx.paths);
  const ledgerOutput = ledger.map(formatAcceptance).join('\n');
  add(
    '8-ledger-retention',
    '验收台账：旧验收留存当时依据，不继续充当当前凭据',
    [
      ledgerOutput,
      `\n  台账共 ${ledger.length} 条不可变验收记录；最新 scope 复核显示 buyerA@L1 当前凭据=${scopeALost.scope.currentCredential}，`,
      `buyerB@L2 当前凭据=${scopeB.scope.currentCredential}。历史验收不被改写，也不被当作当前可交货凭据。`,
    ].join('\n'),
    {
      kind: 'ledger',
      entries: ledger.map((e) => ({
        acceptanceId: e.acceptanceId,
        packageId: e.packageId,
        recipient: e.recipient,
        lot: e.lot,
        acceptedAt: e.acceptedAt,
        credentialAtAcceptance: e.deliveryCredentialAtAcceptance,
        basis: e.basis.map((b) => `${b.assertionId}:${b.stateAtAcceptance}`),
      })),
    },
  );

  const transcript = {
    format: 'inspector-demo-transcript/v1',
    runDir,
    startedAt: new Date().toISOString(),
    phaseCount: phases.length,
    phases: phases.map(({ output, ...rest }) => rest),
  };
  const summary = {
    format: 'inspector-demo-summary/v1',
    runDir,
    final: {
      buyerA_L1_after_all_revocations: compactScope(scopeALost),
      buyerB_L2: compactScope(scopeB),
      ledgerEntries: ledger.length,
    },
    keyFindings: [
      'buyerA 旧持有 r + 新请求 storage 会把 protected.binder 唯一确定为 4，编译器剔除 storage。',
      '放行集合 {range@lab1, other@lab2} 只证 recycled>=3 的最低量，保护项保持 {2,3,4} 可能。',
      '撤回 range 后，独立来源 other 仍可验证交付承诺（替代证据）。',
      '补交 retested 需显式叠加批次可用范围，且重新合看仍安全；引擎不做同名顶替。',
      '全部依据撤回后仅 buyerA@L1 承诺失去当前凭据；旧验收台账保留当时依据；buyerB@L2 不受影响。',
    ],
  };
  const transcriptFile = await writeReport(ctx.paths, 'inspector-demo-transcript', transcript);
  await writeReport(ctx.paths, 'inspector-demo-transcript-readable', { ...transcript, phases });
  const summaryFile = await writeReport(ctx.paths, 'inspector-demo-summary', summary);

  return { runDir, ctx, phases, transcript, summary, transcriptFile, summaryFile };
}

// 供 CLI 打印可读阶段输出。
export function renderDemo(demo) {
  return demo.phases.map((phase) => `\n${phase.output}`).join('\n') + `\n\n${title('演练完成')}\n  产物目录：${demo.runDir}\n  摘要：${demo.summaryFile}\n  完整可读记录：${join(demo.runDir, 'reports', 'inspector-demo-transcript-readable.json')}\n`;
}

export async function readMaterialsFromDirectory(inputDir = 'inputs') {
  // 便捷封装：按目录内容自动识别材料声明与披露合同。
  const { loadMaterials } = await import('./load.mjs');
  return loadMaterials({ inputDir: resolve(inputDir) });
}

// 避免未使用导入告警（readFile 保留给外部脚本按需读取产物）。
export { readFile };
