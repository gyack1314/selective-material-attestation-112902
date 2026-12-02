// 运行目录的本地持久化：可信注册表、证明包、撤回通知、接收者持有状态、
// 追加式验收台账。所有状态都是普通 JSON/JSONL，采购端可离线审计。

import { mkdir, readFile, writeFile, readdir, appendFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { join } from 'node:path';

export const DIRS = {
  trust: 'trust',
  packages: 'packages',
  notices: 'notices',
  state: 'state',
  ledger: 'ledger',
  reports: 'reports',
};

export function runPaths(runDir) {
  const root = runDir;
  return {
    root,
    trustDir: join(root, DIRS.trust),
    registryFile: join(root, DIRS.trust, 'registry.json'),
    packagesDir: join(root, DIRS.packages),
    noticesDir: join(root, DIRS.notices),
    stateDir: join(root, DIRS.state),
    holdingsFile: join(root, DIRS.state, 'holdings.json'),
    revocationsFile: join(root, DIRS.state, 'revocations.json'),
    supplementsFile: join(root, DIRS.state, 'supplements.json'),
    ledgerDir: join(root, DIRS.ledger),
    ledgerFile: join(root, DIRS.ledger, 'acceptance-ledger.jsonl'),
    reportsDir: join(root, DIRS.reports),
  };
}

export async function ensureRunDir(runDir) {
  const paths = runPaths(runDir);
  for (const dir of [
    paths.root,
    paths.trustDir,
    paths.packagesDir,
    paths.noticesDir,
    paths.stateDir,
    paths.ledgerDir,
    paths.reportsDir,
  ]) {
    await mkdir(dir, { recursive: true });
  }
  return paths;
}

async function readJsonIfExists(file, fallback) {
  if (!existsSync(file)) return fallback;
  const text = await readFile(file, 'utf8');
  return JSON.parse(text);
}

export async function writeJson(file, value) {
  await mkdir(join(file, '..'), { recursive: true });
  await writeFile(file, JSON.stringify(value, null, 2) + '\n', 'utf8');
  return file;
}

export async function readJson(file) {
  return JSON.parse(await readFile(file, 'utf8'));
}

// ---- 可信注册表 ----
export async function saveRegistry(paths, registry) {
  return writeJson(paths.registryFile, registry);
}

export async function loadRegistry(paths) {
  return readJsonIfExists(paths.registryFile, null);
}

// ---- 证明包 ----
export function packageFileName(pkg) {
  return `${pkg.packageId.replace(/[^A-Za-z0-9_.-]+/g, '-')}.json`;
}

export async function writePackage(paths, pkg) {
  const file = join(paths.packagesDir, packageFileName(pkg));
  await writeJson(file, pkg);
  return file;
}

export async function readPackageFile(file) {
  return JSON.parse(await readFile(file, 'utf8'));
}

export async function listPackageFiles(paths) {
  if (!existsSync(paths.packagesDir)) return [];
  const names = (await readdir(paths.packagesDir)).filter((n) => n.endsWith('.json')).sort();
  return names.map((name) => join(paths.packagesDir, name));
}

export async function loadAllPackages(paths) {
  const files = await listPackageFiles(paths);
  return Promise.all(files.map((file) => readPackageFile(file)));
}

// ---- 接收者持有状态（含旧包内容；撤回不删除）----
export async function loadHoldingsState(paths) {
  return readJsonIfExists(paths.holdingsFile, {});
}

export async function saveHoldingsState(paths, state) {
  return writeJson(paths.holdingsFile, state);
}

/**
 * 用合同 policy.holders 初始化持有状态（种子为同一接收者的旧包断言 id）。
 * 已存在的状态不覆盖（场景重跑请使用新的 run 目录）。
 */
export async function initHoldingsFromPolicy(paths, policy, offerIndex) {
  const current = await loadHoldingsState(paths);
  if (Object.keys(current).length > 0) return current;
  const state = {};
  for (const [recipient, ids] of Object.entries(policy.holders ?? {})) {
    state[recipient] = ids.map((id) => {
      const offer = offerIndex?.get?.(id);
      return {
        id,
        fact: offer?.fact ?? null,
        source: policy.sources?.[id] ?? offer?._source ?? null,
        since: 'seed-old-package',
        packageId: null,
        deliveredAt: null,
      };
    });
  }
  await saveHoldingsState(paths, state);
  return state;
}

export async function appendHoldings(paths, recipient, entries, meta = {}) {
  const state = await loadHoldingsState(paths);
  const list = state[recipient] ?? [];
  const known = new Set(list.map((e) => (typeof e === 'string' ? e : e.id)));
  for (const entry of entries) {
    if (known.has(entry.id)) continue;
    known.add(entry.id);
    list.push({
      id: entry.id,
      fact: entry.fact ?? null,
      source: entry.source ?? null,
      since: meta.since ?? 'delivery',
      packageId: meta.packageId ?? null,
      deliveredAt: meta.deliveredAt ?? null,
    });
  }
  state[recipient] = list;
  await saveHoldingsState(paths, state);
  return state;
}

export function holdingsForVerify(state, recipient) {
  return (state[recipient] ?? []).map((entry) =>
    typeof entry === 'string' ? { id: entry } : { id: entry.id, fact: entry.fact, source: entry.source },
  );
}

// ---- 撤回通知存储 ----
export async function loadRevocationStore(paths) {
  return readJsonIfExists(paths.revocationsFile, { format: 'revocation-store/v1', notices: [] });
}

export async function appendRevocationNotice(paths, notice) {
  const store = await loadRevocationStore(paths);
  store.notices = store.notices ?? [];
  if (store.notices.some((n) => n.revocationId === notice.revocationId)) {
    throw new Error(`撤回通知 ${notice.revocationId} 已存在`);
  }
  store.notices.push(notice);
  await writeJson(paths.revocationsFile, store);
  const file = join(paths.noticesDir, `${notice.revocationId}.json`);
  await writeJson(file, notice);
  return { store, noticeFile: file };
}

// ---- 批次可用叠加（补交的新证词，例如 retested）----
export async function loadSupplements(paths) {
  return readJsonIfExists(paths.supplementsFile, {});
}

export async function addSupplement(paths, lot, ids) {
  const state = await loadSupplements(paths);
  const current = new Set(state[lot] ?? []);
  for (const id of ids) current.add(id);
  state[lot] = [...current];
  await writeJson(paths.supplementsFile, state);
  return state;
}

// ---- 追加式验收台账 ----
export async function appendAcceptance(paths, entry) {
  await mkdir(paths.ledgerDir, { recursive: true });
  await appendFile(paths.ledgerFile, JSON.stringify(entry) + '\n', 'utf8');
  return entry;
}

export async function readAcceptanceLedger(paths) {
  if (!existsSync(paths.ledgerFile)) return [];
  const text = await readFile(paths.ledgerFile, 'utf8');
  return text
    .split('\n')
    .filter((line) => line.trim())
    .map((line, index) => {
      try {
        return JSON.parse(line);
      } catch (error) {
        throw new Error(`验收台账第 ${index + 1} 行不是合法 JSON：${error.message}`);
      }
    });
}

export async function writeReport(paths, name, report) {
  const file = join(paths.reportsDir, name.endsWith('.json') ? name : `${name}.json`);
  await writeJson(file, report);
  return file;
}
