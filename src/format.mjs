// 终端可读的中文报告格式化（JSON 机器输出由 CLI 的 --json 提供）。

const STATUS_LABEL = {
  precise: '精确结论',
  minimum: '仅能证最低量',
  unproven: '确实未证',
  contradicted: '证据矛盾',
};

const ASSERTION_STATE_LABEL = {
  valid: '有效',
  revoked: '已撤回',
  'invalid-signature': '签名无效',
  'key-mismatch': '公钥不匹配',
  'source-not-admitted': '来源未准入',
  'lot-mismatch': '批次不符',
};

export function line(char = '─', n = 72) {
  return char.repeat(n);
}

export function title(text) {
  return `\n${'='.repeat(72)}\n${text}\n${'='.repeat(72)}`;
}

export function kv(label, value) {
  return `  ${label.padEnd(18, '　')}${value}`;
}

export function formatCommitment(c) {
  const label = STATUS_LABEL[c.status] ?? c.status;
  const possible = c.possible.length ? `；可能值 [${c.possible.join(', ')}]` : '';
  return `  · 承诺 ${c.variable}>=${c.threshold}：【${label}】${possible}\n    ${c.explanation}`;
}

export function formatPrivacy(auditOrDisclosure, { title: t = '披露合看' } = {}) {
  const pinned = Object.entries(auditOrDisclosure.pinned ?? {});
  const possible = Object.entries(auditOrDisclosure.possible ?? {});
  const head = auditOrDisclosure.safe
    ? `  ${t}：安全——没有保护项被唯一确定`
    : `  ${t}：⚠ 保护项被唯一确定 ${pinned.map(([k, v]) => `${k}=${v}`).join('，')}`;
  const lines = [head];
  for (const [name, values] of possible) {
    lines.push(`    ${name} 合看后可能值：[${values.join(', ')}]`);
  }
  for (const leak of auditOrDisclosure.minimalLeakSets ?? []) {
    lines.push(
      `    极小锁定组合：{${leak.ids.join(' + ')}} → ${Object.entries(leak.pinned).map(([k, v]) => `${k}=${v}`).join('，')}`,
    );
  }
  return lines.join('\n');
}

export function formatCompileReport(report) {
  const out = [];
  out.push(title(`编译报告 ${report.packageId}`));
  out.push(kv('接收者', report.recipient));
  out.push(kv('批次', report.lot));
  out.push(kv('签发时间', report.issuedAt));
  out.push(
    kv(
      '容量',
      `权重 ${report.capacity.usedCost}/${report.capacity.budget}，回执条数 ${report.capacity.receiptCount}`,
    ),
  );
  out.push(kv('接收者旧持有', report.heldIds.join('、') || '（无）'));
  out.push('  逐条闸门：');
  for (const d of report.decisions) {
    if (d.action === 'included') {
      out.push(`    ✔ 收录 ${d.id}（${d.source}，投影“${d.fact}”，权重 ${d.cost}）`);
      out.push(`      ${d.detail}`);
    } else {
      const reason = d.reason === 'privacy-leak' ? '披露限制剔除' : d.reason === 'capacity' ? '容量不足剔除' : d.reason;
      out.push(`    ✘ 剔除 ${d.id}（${reason}）`);
      out.push(`      ${d.detail}`);
    }
  }
  out.push('  交付承诺分类：');
  for (const c of report.commitments) out.push(formatCommitment(c));
  out.push(`  编译结论：${report.deliveryReady ? '入选证据可推出全部交付承诺' : '入选证据不足以推出交付承诺'}`);
  out.push(formatPrivacy(report.privacy.requestedUnion, { title: '请求全集合看（含被剔除项，用于看清风险）' }));
  out.push(formatPrivacy(report.privacy.releasedUnion, { title: '实际放行集合合看（写入证明包）' }));
  return out.join('\n');
}

export function formatVerifyReport(report) {
  const out = [];
  out.push(title(`离线查验报告 ${report.packageId}`));
  out.push(kv('接收者/批次', `${report.recipient} / ${report.lot}`));
  out.push(kv('查验时间', report.checkedAt));
  out.push(kv('整包封签', report.packageSignatureValid ? '有效' : '无效'));
  out.push(kv('总体判定', report.verdict));
  out.push('  逐条投影：');
  for (const a of report.assertions) {
    const state = ASSERTION_STATE_LABEL[a.state] ?? a.state;
    const mark = a.usableForCurrentProof ? '✔' : a.state === 'revoked' ? '↩' : '✘';
    out.push(
      `    ${mark} ${a.assertionId} @${a.source}：${state}｜投影“${a.projection}”` +
        (a.revocationId ? `（撤回通知 ${a.revocationId}）` : '') +
        (a.reason ? `｜${a.reason}` : ''),
    );
  }
  if (report.invalidRevocationNotices.length) {
    out.push('  无效撤回通知：');
    for (const n of report.invalidRevocationNotices) out.push(`    ✘ ${n.revocationId}：${n.reason}`);
  }
  out.push('  当前承诺：');
  for (const c of report.commitments) out.push(formatCommitment(c));
  out.push(formatPrivacy(report.disclosure));
  out.push(kv('当前可交货凭据', report.deliveryCredential ? '是' : '否'));
  return out.join('\n');
}

export function formatScopeReport(scope) {
  const out = [];
  out.push(title(`产品可验范围复核 ${scope.recipient} / ${scope.lot}`));
  out.push(kv('查验时间', scope.checkedAt));
  out.push(kv('覆盖证明包', `${scope.packageCount} 份（${scope.packages.map((p) => p.packageId).join('、') || '无'}）`));
  out.push('  全部断言状态：');
  for (const a of scope.assertions) {
    const state = ASSERTION_STATE_LABEL[a.state] ?? a.state;
    const mark = a.usableForCurrentProof ? '✔' : a.state === 'revoked' ? '↩' : '✘';
    out.push(
      `    ${mark} ${a.assertionId} @${a.source}（${a.packageId}）：${state}｜“${a.projection}”` +
        (a.revocationId ? `｜${a.revocationId}` : ''),
    );
  }
  out.push('  依据分组（同投影不同来源 = 独立替代依据）：');
  for (const g of scope.basisGroups) {
    out.push(`    · “${g.projection}” [${g.kind}]`);
    for (const m of g.members) {
      out.push(
        `        - ${m.assertionId} @${m.source}：${ASSERTION_STATE_LABEL[m.state] ?? m.state}` +
          (m.usable ? ' ← 当前可依托' : ''),
      );
    }
  }
  out.push('  承诺汇总：');
  for (const c of scope.commitments) out.push(formatCommitment(c));
  out.push(formatPrivacy(scope.disclosure));
  out.push(kv('当前可交货凭据', scope.currentCredential ? '成立' : '不成立'));
  if (scope.affectedCommitments.length) {
    out.push(`  仅限制受影响承诺：${scope.affectedCommitments.join('；')}`);
  }
  out.push(`  结论：${scope.summary}`);
  return out.join('\n');
}

export function formatAcceptance(entry) {
  return [
    title(`验收记录 ${entry.acceptanceId}`),
    kv('证明包', entry.packageId),
    kv('接收者/批次', `${entry.recipient} / ${entry.lot}`),
    kv('验收时间', entry.acceptedAt),
    kv('验收时凭据', entry.deliveryCredentialAtAcceptance ? '成立' : '不成立'),
    kv('验收时判定', entry.verdictAtAcceptance),
    '  当时依据（不可改写）：',
    ...entry.basis.map(
      (b) =>
        `    · ${b.assertionId} @${b.source}：${ASSERTION_STATE_LABEL[b.stateAtAcceptance] ?? b.stateAtAcceptance}｜“${b.projection}”`,
    ),
    '  当时承诺分类：',
    ...entry.commitmentResults.map(
      (c) => `    · ${c.variable}>=${c.threshold}：【${STATUS_LABEL[c.statusAtAcceptance] ?? c.statusAtAcceptance}】`,
    ),
  ].join('\n');
}

export function formatRevocation(notice) {
  return [
    title(`撤回通知 ${notice.revocationId}`),
    kv('来源', notice.source),
    kv('撤回断言', notice.targetAssertionId),
    kv('原投影', notice.assertionProjection),
    kv('时间', notice.issuedAt),
    kv('原因', notice.reason),
    kv('签名', `${notice.signature.slice(0, 32)}…（Ed25519）`),
  ].join('\n');
}

export function formatTranscriptStep(step, index) {
  const head = `\n── 步骤 ${index + 1}：${step.label} ──`;
  const body = step.output ?? '';
  return `${head}\n${body}`;
}
