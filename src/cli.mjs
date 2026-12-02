// 统一命令行入口：
//   node src/cli.mjs compile  --recipient buyerA --lot L1 --ids storage,range,other
//   node src/cli.mjs verify   build/proof/packages/pkg-....json
//   node src/cli.mjs accept  build/proof/packages/pkg-....json
//   node src/cli.mjs check    --recipient buyerA --lot L1
//   node src/cli.mjs revoke   --id range
//   node src/cli.mjs scenario
//   node src/cli.mjs demo
// 所有命令均为本地离线执行，只使用 Node.js 内置模块。

import { resolve, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadMaterials } from './load.mjs';
import { compileProof } from './compile.mjs';
import { verifyPackage, evaluateScope } from './verify.mjs';
import { acceptPackage, issueRevocation } from './actions.mjs';
import {
  runPaths,
  ensureRunDir,
  saveRegistry,
  loadRegistry,
  writePackage,
  writeReport,
  readPackageFile,
  loadAllPackages,
  loadHoldingsState,
  holdingsForVerify,
  loadRevocationStore,
  appendRevocationNotice,
  initHoldingsFromPolicy,
  appendHoldings,
  loadSupplements,
} from './store.mjs';
import { offerIndex } from './load.mjs';
import { buildTrustRegistry } from './trust.mjs';
import {
  formatCompileReport,
  formatVerifyReport,
  formatScopeReport,
  formatAcceptance,
  formatRevocation,
} from './format.mjs';
import { runSeededScenario, runInspectorDemo, renderDemo } from './scenario.mjs';

const BUNDLED_INPUTS = fileURLToPath(new URL('../inputs/', import.meta.url));

function parseArgs(argv) {
  const args = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        args.flags[key] = true;
      } else {
        args.flags[key] = next;
        i += 1;
      }
    } else {
      args._.push(token);
    }
  }
  return args;
}

function runDirFromFlags(flags, defaultSubdir = 'build/proof') {
  // 显式 --run 相对路径按当前工作目录解析；缺省锚定项目根，保证从任意 cwd
  // 用绝对路径调用 bin 时产物仍落在本项目 build/ 下。
  if (flags.run) return resolve(flags.run);
  return fileURLToPath(new URL(`../${defaultSubdir}`, import.meta.url));
}

/**
 * 材料加载选项：默认对内置 inputs 目录按内容自动识别两个文件的角色；
 * 也可用 --input-dir 指向同构目录，或用 --declaration/--contract 显式指定。
 * --case/--policy 作为文件名候选传入，仍由内容形状决定角色（兼容两种命名）。
 */
function materialLoadOptions(flags) {
  if (flags.declaration && flags.contract) {
    return { declarationPath: resolve(flags.declaration), contractPath: resolve(flags.contract) };
  }
  if (flags['input-dir']) return { inputDir: resolve(flags['input-dir']) };
  const candidates = [];
  for (const flag of ['declaration', 'contract', 'case', 'policy']) {
    if (typeof flags[flag] === 'string') candidates.push(resolve(flags[flag]));
  }
  if (candidates.length) {
    return {
      filePaths: [
        ...new Set([
          ...candidates,
          resolve(BUNDLED_INPUTS, 'case.json'),
          resolve(BUNDLED_INPUTS, 'policy.json'),
        ]),
      ],
    };
  }
  return { inputDir: BUNDLED_INPUTS };
}

function idsFlag(value) {
  if (value === undefined || value === true) return [];
  return String(value).split(',').map((s) => s.trim()).filter(Boolean);
}

function emitJson(value) {
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}

async function cmdCompile(flags) {
  const runDir = runDirFromFlags(flags);
  const materials = await loadMaterials(materialLoadOptions(flags));
  const { caseData, policy, hashes } = materials;
  const recipient = flags.recipient;
  const lot = flags.lot;
  const requestedIds = idsFlag(flags.ids);
  if (!recipient || !lot || requestedIds.length === 0) {
    throw new Error('compile 需要 --recipient、--lot 与 --ids a,b,c');
  }
  const paths = await ensureRunDir(runDir);
  const registry = buildTrustRegistry(caseData.admittedSources);
  await saveRegistry(paths, registry);
  const offerById = offerIndex(caseData);
  await initHoldingsFromPolicy(paths, policy, offerById);

  const holdingsState = await loadHoldingsState(paths);
  const holdings = holdingsForVerify(holdingsState, recipient);
  const supplementsState = await loadSupplements(paths);
  const supplements = [...new Set([...(supplementsState[lot] ?? []), ...idsFlag(flags.supplement)])];

  const { pkg, report } = compileProof({
    caseData,
    policy,
    recipient,
    lot,
    requestedIds,
    holdings,
    supplements,
    inputHashes: hashes,
    trustRegistry: registry,
  });
  const pkgFile = await writePackage(paths, pkg);
  const reportFile = await writeReport(paths, `compile-${pkg.packageId}`, { ...report, packageFile: pkgFile });
  await appendHoldings(
    paths,
    recipient,
    report.included.map((i) => ({ id: i.id, fact: i.fact, source: i.source })),
    { packageId: pkg.packageId, deliveredAt: pkg.issuedAt },
  );

  if (flags.json) {
    emitJson({ report, packageFile: pkgFile, reportFile });
  } else {
    process.stdout.write(formatCompileReport(report) + `\n  证明包已写入：${pkgFile}\n  编译报告：${reportFile}\n`);
  }
  return 0;
}

async function resolveVerificationContext(flags, pkg) {
  const runDir = runDirFromFlags(flags);
  const paths = runPaths(runDir);
  const registry = (await loadRegistry(paths)) ?? null;
  const revocationStore = await loadRevocationStore(paths);
  let revocations = revocationStore.notices;
  if (flags.revocations) {
    const external = await readPackageFile(resolve(flags.revocations));
    revocations = Array.isArray(external) ? external : external.notices ?? [];
  }
  let holdings = [];
  if (flags.holdings) {
    const external = await readPackageFile(resolve(flags.holdings));
    holdings = Array.isArray(external) ? external : external[pkg.recipient] ?? external.holdings ?? [];
  } else {
    const state = await loadHoldingsState(paths);
    holdings = holdingsForVerify(state, pkg.recipient);
  }
  return { paths, registry, revocations, holdings };
}

async function cmdVerify(args) {
  const packageArg = args._[0] ?? args.flags.package;
  if (!packageArg) throw new Error('verify 需要证明包文件路径作为位置参数，或 --package <path>');
  const pkg = await readPackageFile(resolve(packageArg));
  const { registry, revocations, holdings } = await resolveVerificationContext(args.flags, pkg);
  const report = verifyPackage(pkg, { trustedRegistry: registry, revocations, holdings });
  if (args.flags.json) emitJson(report);
  else process.stdout.write(formatVerifyReport(report) + '\n');
  return 0;
}

async function cmdAccept(args) {
  const packageArg = args._[0] ?? args.flags.package;
  if (!packageArg) throw new Error('accept 需要证明包文件路径作为位置参数');
  const pkg = await readPackageFile(resolve(packageArg));
  const { paths, registry, revocations, holdings } = await resolveVerificationContext(args.flags, pkg);
  const report = verifyPackage(pkg, { trustedRegistry: registry, revocations, holdings });
  const entry = await acceptPackage({ paths, pkg, report, note: args.flags.note ?? 'CLI 验收入口记录' });
  if (args.flags.json) emitJson({ acceptance: entry, verify: report });
  else process.stdout.write(formatVerifyReport(report) + '\n' + formatAcceptance(entry) + '\n');
  return 0;
}

async function cmdCheck(flags) {
  const runDir = runDirFromFlags(flags);
  const recipient = flags.recipient;
  const lot = flags.lot;
  if (!recipient || !lot) throw new Error('check 需要 --recipient 与 --lot');
  const paths = runPaths(runDir);
  const registry = await loadRegistry(paths);
  const packages = await loadAllPackages(paths);
  const state = await loadHoldingsState(paths);
  const holdings = holdingsForVerify(state, recipient);
  const revocationStore = await loadRevocationStore(paths);
  const scope = evaluateScope({
    recipient,
    lot,
    packages,
    holdings,
    revocations: revocationStore.notices,
    trustedRegistry: registry,
  });
  if (flags.json) emitJson(scope);
  else process.stdout.write(formatScopeReport(scope) + '\n');
  return 0;
}

async function cmdRevoke(flags) {
  const runDir = runDirFromFlags(flags);
  const assertionId = flags.id ?? flags.assertion;
  if (!assertionId) throw new Error('revoke 需要 --id <断言 id>');
  const { caseData, policy } = await loadMaterials(materialLoadOptions(flags));
  const paths = await ensureRunDir(runDir);
  const notice = issueRevocation({
    caseData,
    policy,
    assertionId,
    reason: flags.reason ?? 'CLI 撤回通知',
    targetLot: flags.lot ?? null,
  });
  const { noticeFile } = await appendRevocationNotice(paths, notice);
  if (flags.json) emitJson({ notice, noticeFile });
  else process.stdout.write(formatRevocation(notice) + `\n  通知已登记：${noticeFile}\n`);
  return 0;
}

async function cmdScenario(flags) {
  const runDir = runDirFromFlags(flags, 'build/scenario');
  const materials = await loadMaterials(materialLoadOptions(flags));
  const result = await runSeededScenario({
    caseData: materials.caseData,
    policy: materials.policy,
    inputHashes: materials.hashes,
    runDir,
    clean: !flags['no-clean'],
  });
  if (flags.json) {
    emitJson(result.transcript);
  } else {
    for (const step of result.steps) {
      process.stdout.write(`\n── 步骤 ${step.index + 1}：${step.label} ──\n${step.output}\n`);
    }
    process.stdout.write(
      `\n场景完成：${result.steps.length} 步；结构化记录 ${result.transcriptFile}\n运行目录：${runDir}\n`,
    );
  }
  return 0;
}

async function cmdDemo(flags) {
  const runDir = runDirFromFlags(flags, 'build/demo');
  const materials = await loadMaterials(materialLoadOptions(flags));
  const demo = await runInspectorDemo({
    caseData: materials.caseData,
    policy: materials.policy,
    inputHashes: materials.hashes,
    runDir,
    clean: !flags['no-clean'],
  });
  if (flags.json) {
    emitJson({ summary: demo.summary, phases: demo.transcript.phases });
  } else {
    process.stdout.write(renderDemo(demo));
  }
  return 0;
}

export async function main(argv = process.argv.slice(2)) {
  const [command, ...rest] = argv;
  const args = parseArgs(rest);
  try {
    switch (command) {
      case 'compile':
        return await cmdCompile(args.flags);
      case 'verify':
        return await cmdVerify(args);
      case 'accept':
        return await cmdAccept(args);
      case 'check':
        return await cmdCheck(args.flags);
      case 'revoke':
        return await cmdRevoke(args.flags);
      case 'scenario':
        return await cmdScenario(args.flags);
      case 'demo':
        return await cmdDemo(args.flags);
      case 'help':
      case '--help':
      case '-h':
      case undefined:
        process.stdout.write(helpText());
        return 0;
      default:
        throw new Error(`未知命令 ${String(command)}。可用：compile | verify | accept | check | revoke | scenario | demo | help`);
    }
  } catch (error) {
    const code = error?.code ? `[${error.code}] ` : '';
    process.stderr.write(`错误：${code}${error?.message ?? error}\n`);
    if (flagsDebug()) process.stderr.write(`${error?.stack ?? ''}\n`);
    return 1;
  }
}

function flagsDebug() {
  return process.env.PROOF_DEBUG === '1';
}

export function helpText() {
  return `选择性材料披露证明包工具（Node.js 内置模块，离线可用）

用法：node src/cli.mjs <命令> [选项]

命令：
  compile   编译证明包   --recipient buyerA --lot L1 --ids storage,range,other
                        [--run build/proof] [--supplement retested]
                        [--input-dir inputs] [--declaration d.json --contract c.json] [--json]
  verify    离线查验包   <package.json> [--run build/proof] [--revocations notices.json]
                        [--holdings holdings.json] [--json]
  accept    验收入账     <package.json> [--run build/proof] [--note "..."] [--json]
  check     复核产品范围 --recipient buyerA --lot L1 [--run build/proof] [--json]
  revoke    签发撤回通知 --id range [--run build/proof] [--reason "..."] [--lot L1]
  scenario  执行合同 requests 脚本（6 步合成场景）
  demo      完整检验员走查（补交、撤回、重查、台账留存、影响范围）
  help      显示本帮助

材料文件按内容自动识别角色：含 offers/unknowns 的是材料声明（本仓库 inputs/policy.json），
含 requests/holders 的是披露合同（本仓库 inputs/case.json）；可用 --input-dir 替换目录。
所有产物默认写入 build/ 下对应运行目录；--json 输出机器可读报告。
`;
}

// 直接运行时执行。
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then((code) => {
    process.exitCode = code ?? 0;
  });
}

// basename 仅用于潜在的外部提示。
export const cliName = basename(process.argv[1] ?? 'cli.mjs');
