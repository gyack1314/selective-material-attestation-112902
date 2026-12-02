import assert from 'node:assert/strict';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { loadMaterials } from '../src/load.mjs';
import { compileProof } from '../src/compile.mjs';
import { verifyPackage, evaluateScope, verifyRevocationNotice } from '../src/verify.mjs';
import { issueRevocation } from '../src/actions.mjs';
import { runSeededScenario, runInspectorDemo } from '../src/scenario.mjs';
import { loadAllPackages } from '../src/store.mjs';
import { parseFact } from '../src/facts.mjs';

const FIXED_NOW = new Date('2026-12-02T08:00:00.000Z');

async function tempDir(t, prefix = 'mat-attest-') {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test('内置资料按内容自动识别角色：声明=policy.json，合同=case.json', async () => {
  const materials = await loadMaterials();
  assert.equal(materials.roles.declaration, 'policy.json');
  assert.equal(materials.roles.contract, 'case.json');
  assert.deepEqual(materials.caseData.protected, ['binder']);
  assert.ok(materials.caseData.offers.some((o) => o.id === 'retested'));
  assert.deepEqual(materials.policy.requests.length, 6);
});

test('buyerA 编译：r+storage 锁定 binder=4，storage 被披露闸门剔除', async () => {
  const { caseData, policy } = await loadMaterials();
  const { pkg, report } = compileProof({
    caseData,
    policy,
    recipient: 'buyerA',
    lot: 'L1',
    requestedIds: ['storage', 'range', 'other'],
    now: FIXED_NOW,
    packageId: 'pkg-test-a',
  });

  assert.deepEqual(report.included.map((i) => i.id), ['range', 'other']);
  assert.equal(report.excluded.length, 1);
  assert.equal(report.excluded[0].id, 'storage');
  assert.equal(report.excluded[0].reason, 'privacy-leak');
  assert.match(report.excluded[0].detail, /binder=4/);

  // 请求全集合看的极小锁定组合只有 {r, storage}。
  const leaks = report.privacy.requestedUnion.minimalLeakSets;
  assert.equal(leaks.length, 1);
  assert.deepEqual(leaks[0].ids, ['r', 'storage']);
  assert.deepEqual(leaks[0].pinned, { binder: 4 });
  assert.equal(report.privacy.requestedUnion.safe, false);

  // 放行集合安全，binder 仍有三种可能。
  assert.equal(report.privacy.releasedUnion.safe, true);
  assert.deepEqual(report.privacy.releasedUnion.possible.binder, [2, 3, 4]);

  // 承诺只能给最低量结论。
  assert.equal(report.commitments[0].status, 'minimum');
  assert.deepEqual(report.commitments[0].possible, [3, 4, 5]);
  assert.equal(report.deliveryReady, true);

  // 包结构与签名齐全。
  assert.equal(pkg.format, 'material-proof-package/v1');
  assert.equal(pkg.assertions.length, 2);
  assert.ok(pkg.packageSignature);
  for (const assertion of pkg.assertions) {
    assert.ok(assertion.signature);
    assert.ok(assertion.sourcePublicKey.x);
  }
});

test('buyerB 编译：无旧持有，storage 给出精确结论且保护项不可辨认', async () => {
  const { caseData, policy } = await loadMaterials();
  const { pkg, report } = compileProof({
    caseData,
    policy,
    recipient: 'buyerB',
    lot: 'L2',
    requestedIds: ['storage'],
    now: FIXED_NOW,
    packageId: 'pkg-test-b',
  });
  assert.deepEqual(report.included.map((i) => i.id), ['storage']);
  assert.equal(report.commitments[0].status, 'precise');
  assert.deepEqual(report.commitments[0].possible, [3]);
  assert.equal(report.privacy.releasedUnion.safe, true);
  assert.deepEqual(report.privacy.releasedUnion.possible.binder, [2, 3, 4, 5]);

  const reportVerify = verifyPackage(pkg);
  assert.equal(reportVerify.deliveryCredential, true);
  assert.equal(reportVerify.verdict, 'deliverable-and-disclosure-safe');
  assert.equal(reportVerify.assertions[0].state, 'valid');
});

test('证明包可仅凭自身内容离线验证；篡改任一字段即验签失败', async () => {
  const { caseData, policy } = await loadMaterials();
  const { pkg } = compileProof({
    caseData,
    policy,
    recipient: 'buyerA',
    lot: 'L1',
    requestedIds: ['range', 'other'],
    now: FIXED_NOW,
    packageId: 'pkg-standalone',
  });

  // 不提供注册表、撤回、持有资料：包内公钥 + 签名自洽。
  const standalone = verifyPackage(pkg);
  assert.equal(standalone.packageSignatureValid, true);
  assert.equal(standalone.packageAuthentic, true);
  assert.equal(standalone.deliveryCredential, true);

  // 携带接收者旧持有 r 时，合看仍安全（包内只有 >=3 投影）。
  const withHoldings = verifyPackage(pkg, { holdings: [{ id: 'r', fact: 'binder+recycled=7' }] });
  assert.equal(withHoldings.disclosure.safe, true);
  assert.deepEqual(withHoldings.disclosure.possible.binder, [2, 3, 4]);

  // 篡改投影事实。
  const tampered = structuredClone(pkg);
  tampered.assertions[0].projection = 'recycled=9';
  tampered.assertions[0].constraint.rhs = 9;
  const tamperReport = verifyPackage(tampered, { holdings: [{ id: 'r', fact: 'binder+recycled=7' }] });
  assert.equal(tamperReport.packageAuthentic, false);
  assert.equal(tamperReport.deliveryCredential, false);
  assert.ok(tamperReport.assertions.some((a) => a.state === 'invalid-signature'));
});

test('编译结果确定性：相同输入与固定时钟产生逐字节相同的包', async () => {
  const { caseData, policy } = await loadMaterials();
  const opts = {
    caseData,
    policy,
    recipient: 'buyerA',
    lot: 'L1',
    requestedIds: ['range', 'other'],
    now: FIXED_NOW,
    packageId: 'pkg-deterministic',
  };
  const first = compileProof(opts).pkg;
  const second = compileProof(opts).pkg;
  assert.equal(JSON.stringify(first), JSON.stringify(second));
});

test('缺权限与缺批次证词直接失败，且不做同名顶替', async () => {
  const { caseData, policy } = await loadMaterials();

  assert.throws(
    () =>
      compileProof({
        caseData,
        policy,
        recipient: 'outsider',
        lot: 'L1',
        requestedIds: ['range'],
      }),
    (error) => error.code === 'UNAUTHORIZED_RECIPIENT',
  );

  await assert.rejects(
    (async () => {
      compileProof({
        caseData,
        policy,
        recipient: 'buyerB',
        lot: 'L2',
        requestedIds: ['range'],
      });
    })(),
    (error) => error.code === 'EVIDENCE_NOT_AVAILABLE_FOR_LOT',
  );

  try {
    compileProof({
      caseData,
      policy,
      recipient: 'buyerB',
      lot: 'L2',
      requestedIds: ['range'],
    });
    assert.fail('应当抛出 EVIDENCE_NOT_AVAILABLE_FOR_LOT');
  } catch (error) {
    assert.equal(error.code, 'EVIDENCE_NOT_AVAILABLE_FOR_LOT');
    // 同投影的 other/retested 仅作为信息列出，编译器不会自动替换。
    const candidates = error.sameProjectionCandidates.map((c) => c.id);
    assert.ok(candidates.includes('other'));
    assert.ok(candidates.includes('retested'));
    assert.deepEqual(error.availableIds, ['storage']);
  }

  assert.throws(
    () =>
      compileProof({
        caseData,
        policy,
        recipient: 'buyerA',
        lot: 'L9',
        requestedIds: ['range'],
      }),
    (error) => error.code === 'UNKNOWN_LOT',
  );
});

test('容量按 cost 权重封顶 receiptLimit，超重候选被剔除', () => {
  const declaration = {
    unknowns: { x: [1, 2, 3] },
    protected: ['x'],
    threshold: { x: 2 },
    offers: [
      { id: 'heavy', fact: 'x>=2', cost: 2, constraint: parseFact('x>=2') },
      { id: 'light', fact: 'x>=2', cost: 1, constraint: parseFact('x>=2') },
    ],
    admittedSources: ['s1'],
    receiptLimit: 2,
  };
  const contract = {
    lots: ['L'],
    holders: { u: [] },
    requests: [],
    sources: { heavy: 's1', light: 's1' },
    available: { L: ['heavy', 'light'] },
  };
  const { report } = compileProof({
    caseData: declaration,
    policy: contract,
    recipient: 'u',
    lot: 'L',
    requestedIds: ['heavy', 'light'],
    now: FIXED_NOW,
    packageId: 'pkg-capacity',
  });
  assert.deepEqual(report.included.map((i) => i.id), ['heavy']);
  assert.equal(report.excluded[0].id, 'light');
  assert.equal(report.excluded[0].reason, 'capacity');
  assert.equal(report.capacity.usedCost, 2);
});

test('撤回通知验签与按来源匹配；无效通知不产生撤回效果', async () => {
  const { caseData, policy } = await loadMaterials();
  const { pkg } = compileProof({
    caseData,
    policy,
    recipient: 'buyerA',
    lot: 'L1',
    requestedIds: ['range', 'other'],
    now: FIXED_NOW,
    packageId: 'pkg-rev',
  });
  const notice = issueRevocation({
    caseData,
    policy,
    assertionId: 'range',
    now: new Date('2026-12-02T09:00:00Z'),
    revocationId: 'rev-test-1',
  });
  const check = verifyRevocationNotice(notice);
  assert.equal(check.valid, true);

  const afterRange = verifyPackage(pkg, { revocations: [notice], holdings: [{ id: 'r', fact: 'binder+recycled=7' }] });
  const rangeReport = afterRange.assertions.find((a) => a.assertionId === 'range');
  const otherReport = afterRange.assertions.find((a) => a.assertionId === 'other');
  assert.equal(rangeReport.state, 'revoked');
  assert.equal(rangeReport.revocationId, 'rev-test-1');
  assert.equal(otherReport.state, 'valid');
  assert.equal(afterRange.deliveryCredential, true);
  assert.equal(afterRange.commitments[0].status, 'minimum');

  // 伪造签名的通知无效，不能撤回。
  const forged = structuredClone(notice);
  forged.signature = Buffer.from('forged-signature-bytes').toString('base64');
  assert.equal(verifyRevocationNotice(forged).valid, false);
  const withForged = verifyPackage(pkg, { revocations: [forged] });
  assert.ok(withForged.assertions.every((a) => a.state === 'valid'));
  assert.equal(withForged.invalidRevocationNotices.length, 1);

  // 撤回全部依据后承诺确实未证。
  const noticeOther = issueRevocation({
    caseData,
    policy,
    assertionId: 'other',
    now: new Date('2026-12-02T09:05:00Z'),
    revocationId: 'rev-test-2',
  });
  const allGone = verifyPackage(pkg, { revocations: [notice, noticeOther] });
  assert.equal(allGone.deliveryCredential, false);
  assert.equal(allGone.commitments[0].status, 'unproven');
});

test('evaluateScope 跨包聚合：替代依据分组与受影响承诺精确到接收者×批次', async (t) => {
  const dir = await tempDir(t);
  const { caseData, policy } = await loadMaterials();
  const scenario = await runSeededScenario({
    caseData,
    policy,
    runDir: join(dir, 'scenario'),
    clean: true,
  });
  const packages = await loadAllPackages(scenario.ctx.paths);
  const scope = evaluateScope({
    recipient: 'buyerA',
    lot: 'L1',
    packages,
    holdings: [{ id: 'r', fact: 'binder+recycled=7' }],
    revocations: [],
  });
  assert.equal(scope.packageCount, 1);
  assert.equal(scope.currentCredential, true);
  assert.ok(scope.basisGroups.some((g) => g.kind === 'independent-alternatives'));
});

test('种子 requests 脚本完整执行：撤回 range 后 buyerA 仍由 other 交付，buyerB 精确', async (t) => {
  const dir = await tempDir(t);
  const { caseData, policy } = await loadMaterials();
  const result = await runSeededScenario({
    caseData,
    policy,
    runDir: join(dir, 'seeded'),
    clean: true,
  });
  assert.equal(result.steps.length, 6);

  const [dA, dB, vA1, rev, vA2, vB] = result.steps;
  assert.equal(dA.data.kind, 'deliver');
  assert.deepEqual(dA.data.included, ['range', 'other']);
  assert.deepEqual(dA.data.excluded.map((e) => [e.id, e.reason]), [['storage', 'privacy-leak']]);
  assert.equal(dA.data.requestedUnionSafe, false);
  assert.deepEqual(dA.data.requestedUnionPinned, { binder: 4 });
  assert.equal(dA.data.releasedUnionSafe, true);
  assert.ok(dA.data.acceptanceId.startsWith('acc-buyerA-L1-'));

  assert.deepEqual(dB.data.included, ['storage']);
  assert.equal(dB.data.commitments[0].status, 'precise');

  assert.equal(vA1.data.deliveryCredential, true);
  assert.deepEqual(vA1.data.assertions.map((a) => a.state), ['valid', 'valid']);

  assert.equal(rev.data.assertionId, 'range');

  assert.equal(vA2.data.deliveryCredential, true);
  const a2States = Object.fromEntries(vA2.data.assertions.map((a) => [a.id, a.state]));
  assert.equal(a2States.range, 'revoked');
  assert.equal(a2States.other, 'valid');
  assert.equal(vA2.data.commitments[0].status, 'minimum');

  assert.equal(vB.data.deliveryCredential, true);
  const bStates = Object.fromEntries(vB.data.assertions.map((a) => [a.id, a.state]));
  assert.equal(bStates.storage, 'valid');
  assert.equal(vB.data.commitments[0].status, 'precise');

  // 台账与产物文件确实落盘。
  const ledger = await readFile(join(dir, 'seeded', 'ledger', 'acceptance-ledger.jsonl'), 'utf8');
  assert.equal(ledger.split('\n').filter((l) => l.trim()).length, 2);
  const transcript = JSON.parse(await readFile(join(dir, 'seeded', 'reports', 'seeded-scenario-transcript.json'), 'utf8'));
  assert.equal(transcript.stepCount, 6);
});

test('检验员完整走查：补交、全部撤回、范围丧失、B 不受牵连、台账留存', async (t) => {
  const dir = await tempDir(t);
  const { caseData, policy } = await loadMaterials();
  const demo = await runInspectorDemo({
    caseData,
    policy,
    runDir: join(dir, 'demo'),
    clean: true,
  });

  assert.equal(demo.phases.length, 9);
  const finalA = demo.summary.final.buyerA_L1_after_all_revocations;
  assert.equal(finalA.currentCredential, false);
  assert.deepEqual(finalA.affectedCommitments, ['buyerA@L1: recycled>=3']);
  assert.deepEqual(finalA.assertions.map((a) => a.state).sort(), ['revoked', 'revoked', 'revoked']);
  assert.equal(finalA.commitments[0].status, 'unproven');

  const finalB = demo.summary.final.buyerB_L2;
  assert.equal(finalB.currentCredential, true);
  assert.equal(finalB.commitments[0].status, 'precise');
  assert.deepEqual(finalB.assertions.map((a) => a.id), ['storage']);

  assert.equal(demo.summary.final.ledgerEntries, 3);
  const ledgerText = await readFile(join(dir, 'demo', 'ledger', 'acceptance-ledger.jsonl'), 'utf8');
  const entries = ledgerText.trim().split('\n').map((l) => JSON.parse(l));
  // 旧验收保留当时依据：第一条验收时 range/other 均有效。
  const firstA = entries.find((e) => e.acceptanceId === 'acc-buyerA-L1-001');
  assert.equal(firstA.deliveryCredentialAtAcceptance, true);
  assert.deepEqual(
    firstA.basis.map((b) => [b.assertionId, b.stateAtAcceptance]),
    [['range', 'valid'], ['other', 'valid']],
  );
  // 台账是追加式的，没有任何条目被后续撤回改写。
  assert.equal(entries.length, 3);
});
