// 验收入口与撤回通知签发：
// - acceptPackage：把某次查验结论作为“当时依据”追加进不可变验收台账；
// - issueRevocation：由断言来源用本地 Ed25519 键签发撤回通知。

import { randomBytes } from 'node:crypto';
import { signObject, sourceKeyPair } from './trust.mjs';
import { appendAcceptance } from './store.mjs';

export function newAcceptanceId(now = new Date(), seq) {
  const stamp = now.toISOString().replace(/[-:T.Z]/g, '').slice(0, 14);
  return `acc-${stamp}-${String(seq ?? randomBytes(2).toString('hex')).padStart(3, '0')}`;
}

export function newRevocationId(assertionId, now = new Date()) {
  const stamp = now.toISOString().replace(/[-:T.Z]/g, '').slice(0, 14);
  return `rev-${assertionId}-${stamp}`;
}

/**
 * 基于查验报告生成并追加一条验收记录。
 * 台账只追加、不改写：撤回后重新查验的结论另存为报告，旧验收永远保留当时依据。
 */
export async function acceptPackage({
  paths,
  pkg,
  report,
  now = new Date(),
  acceptanceId,
  note = '采购端对证明包的点时验收',
}) {
  const id = acceptanceId ?? newAcceptanceId(now);
  const basis = report.assertions.map((a) => ({
    assertionId: a.assertionId,
    source: a.source,
    projection: a.projection,
    stateAtAcceptance: a.state,
    usableAtAcceptance: a.usableForCurrentProof,
    revocationIdAtAcceptance: a.revocationId,
  }));
  const entry = {
    format: 'acceptance-record/v1',
    acceptanceId: id,
    packageId: pkg.packageId,
    packageFile: null,
    recipient: pkg.recipient,
    lot: pkg.lot,
    acceptedAt: now instanceof Date ? now.toISOString() : new Date(now).toISOString(),
    note,
    commitmentResults: report.commitments.map((c) => ({
      variable: c.variable,
      threshold: c.threshold,
      statusAtAcceptance: c.status,
      possible: c.possible,
      sufficient: c.sufficient,
    })),
    disclosureAtAcceptance: {
      safe: report.disclosure.safe,
      pinned: report.disclosure.pinned,
      possible: report.disclosure.possible,
    },
    basis,
    deliveryCredentialAtAcceptance: report.deliveryCredential,
    verdictAtAcceptance: report.verdict,
  };
  await appendAcceptance(paths, entry);
  return entry;
}

/**
 * 签发撤回通知。撤回权属于断言来源本身（policy.sources[id]）。
 * 通知自包含来源公钥，采购端可离线验签。
 */
export function issueRevocation({
  caseData,
  policy,
  assertionId,
  reason = 'source-withdrawal',
  now = new Date(),
  revocationId,
  targetLot = null,
}) {
  const offer = caseData.offers.find((o) => o.id === assertionId);
  if (!offer) {
    const error = new Error(`无法撤回：断言 ${assertionId} 不在 offers 中`);
    error.code = 'UNKNOWN_ASSERTION';
    throw error;
  }
  const source = policy.sources[assertionId];
  if (!source) {
    const error = new Error(`无法撤回：断言 ${assertionId} 没有来源映射`);
    error.code = 'UNMAPPED_SOURCE';
    throw error;
  }
  const keyPair = sourceKeyPair(source);
  const id = revocationId ?? newRevocationId(assertionId, now);
  const notice = {
    format: 'revocation-notice/v1',
    revocationId: id,
    source,
    targetAssertionId: assertionId,
    assertionProjection: offer.fact,
    targetLot,
    reason,
    issuedAt: now instanceof Date ? now.toISOString() : new Date(now).toISOString(),
    signerPublicKey: keyPair.publicJwk,
  };
  notice.signature = signObject(notice, keyPair.privateKey);
  return notice;
}
