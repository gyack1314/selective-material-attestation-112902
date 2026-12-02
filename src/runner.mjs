// 有状态的场景运行器：把编译、落盘、持有状态更新、撤回存储、验收台账、
// 离线查验与跨包范围复核串成可重复执行的本地流程。

import { compileProof } from './compile.mjs';
import { verifyPackage, evaluateScope } from './verify.mjs';
import { acceptPackage, issueRevocation } from './actions.mjs';
import { offerIndex } from './load.mjs';
import { buildTrustRegistry } from './trust.mjs';
import {
  ensureRunDir,
  saveRegistry,
  initHoldingsFromPolicy,
  loadHoldingsState,
  holdingsForVerify,
  appendHoldings,
  loadRevocationStore,
  appendRevocationNotice,
  writePackage,
  loadAllPackages,
  loadSupplements,
  addSupplement,
  runPaths,
} from './store.mjs';

export const SCENARIO_START = new Date('2026-12-02T08:00:00.000Z');

export async function createRunContext({ runDir, caseData, policy, inputHashes = {}, start = SCENARIO_START }) {
  const paths = await ensureRunDir(runDir);
  const registry = buildTrustRegistry(caseData.admittedSources);
  await saveRegistry(paths, registry);
  const offerById = offerIndex(caseData);
  await initHoldingsFromPolicy(paths, policy, offerById);
  const supplementsState = await loadSupplements(paths);

  let clockMs = start.getTime();
  let revokeSeq = 0;
  const seqByKey = new Map();
  const latestByKey = new Map();

  const tick = (minutes = 2) => {
    clockMs += minutes * 60_000;
    return new Date(clockMs);
  };

  async function currentHoldings(recipient) {
    const state = await loadHoldingsState(paths);
    return holdingsForVerify(state, recipient);
  }

  async function currentRevocations() {
    const store = await loadRevocationStore(paths);
    return store.notices;
  }

  /** 交付：编译 -> 落包 -> 更新接收者持有 -> 查验 -> 追加验收台账。 */
  async function deliver({
    recipient,
    lot,
    ids,
    supplements = [],
    minutes = 2,
    accept = true,
    acceptanceNote,
  }) {
    const now = tick(minutes);
    const key = `${recipient}@${lot}`;
    const seq = (seqByKey.get(key) ?? 0) + 1;
    seqByKey.set(key, seq);
    const packageId = `pkg-${recipient}-${lot}-${String(seq).padStart(3, '0')}`;

    const held = await currentHoldings(recipient);
    const supplementIds = [...new Set([...(supplementsState[lot] ?? []), ...supplements])];
    const { pkg, report } = compileProof({
      caseData,
      policy,
      recipient,
      lot,
      requestedIds: ids,
      holdings: held,
      supplements: supplementIds,
      now,
      packageId,
      inputHashes,
      trustRegistry: registry,
    });
    const pkgFile = await writePackage(paths, pkg);

    await appendHoldings(
      paths,
      recipient,
      report.included.map((i) => ({ id: i.id, fact: i.fact, source: i.source })),
      { packageId, deliveredAt: now.toISOString() },
    );
    latestByKey.set(key, packageId);

    const revocations = await currentRevocations();
    const verifyReport = verifyPackage(pkg, {
      trustedRegistry: registry,
      revocations,
      holdings: held,
      now,
    });

    let acceptance = null;
    if (accept) {
      acceptance = await acceptPackage({
        paths,
        pkg,
        report: verifyReport,
        now,
        acceptanceId: `acc-${recipient}-${lot}-${String(seq).padStart(3, '0')}`,
        note: acceptanceNote ?? `交付 ${ids.join('+')} 的点时验收`,
      });
    }

    return { now, pkg, report, verifyReport, acceptance, pkgFile, packageId };
  }

  /** 对最近一次交付的包做单包离线查验。 */
  async function validate({ recipient, lot, minutes = 2 }) {
    const now = tick(minutes);
    const key = `${recipient}@${lot}`;
    const packages = await loadAllPackages(paths);
    const preferred = latestByKey.get(key);
    const pkg =
      packages.find((p) => p.packageId === preferred && p.recipient === recipient && p.lot === lot) ??
      [...packages].reverse().find((p) => p.recipient === recipient && p.lot === lot);
    if (!pkg) {
      const error = new Error(`找不到 ${recipient}@${lot} 的证明包，请先执行 deliver`);
      error.code = 'PACKAGE_NOT_FOUND';
      throw error;
    }
    const held = await currentHoldings(recipient);
    const revocations = await currentRevocations();
    const report = verifyPackage(pkg, { trustedRegistry: registry, revocations, holdings: held, now });
    return { now, pkg, report };
  }

  /** 跨包复核某接收者×批次的当前可验范围。 */
  async function checkScope({ recipient, lot, minutes = 1 }) {
    const now = tick(minutes);
    const packages = await loadAllPackages(paths);
    const held = await currentHoldings(recipient);
    const revocations = await currentRevocations();
    const scope = evaluateScope({
      recipient,
      lot,
      packages,
      holdings: held,
      revocations,
      trustedRegistry: registry,
      now,
    });
    return { now, scope };
  }

  /** 签发并登记撤回通知。 */
  async function revoke({ assertionId, reason = 'source-withdrawal', targetLot = null, minutes = 2 }) {
    const now = tick(minutes);
    revokeSeq += 1;
    const notice = issueRevocation({
      caseData,
      policy,
      assertionId,
      reason,
      now,
      revocationId: `rev-${assertionId}-${String(revokeSeq).padStart(3, '0')}`,
      targetLot,
    });
    const { noticeFile } = await appendRevocationNotice(paths, notice);
    return { now, notice, noticeFile };
  }

  /** 补交：把新的可用证词 id 加入批次叠加（不自动顶替任何证据）。 */
  async function supplement({ lot, ids }) {
    const state = await addSupplement(paths, lot, ids);
    for (const id of ids) {
      if (!supplementsState[lot]) supplementsState[lot] = [];
      if (!supplementsState[lot].includes(id)) supplementsState[lot].push(id);
    }
    return state;
  }

  return {
    paths,
    registry,
    tick,
    deliver,
    validate,
    checkScope,
    revoke,
    supplement,
    latestByKey,
  };
}

export { runPaths };
