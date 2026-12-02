import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repoRoot = fileURLToPath(new URL('../', import.meta.url));
const bin = (name) => join(repoRoot, 'bin', name);

function run(args, options = {}) {
  return spawnSync(process.execPath, args, {
    cwd: repoRoot,
    encoding: 'utf8',
    timeout: 60_000,
    ...options,
  });
}

async function tempDir(t) {
  const dir = await mkdtemp(join(tmpdir(), 'mat-cli-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test('compile + verify + check CLI 链路在临时运行目录可用', async (t) => {
  const dir = await tempDir(t);
  const runDir = join(dir, 'run');

  const compiled = run([
    bin('compile-proof.mjs'),
    '--recipient', 'buyerA',
    '--lot', 'L1',
    '--ids', 'storage,range,other',
    '--run', runDir,
    '--json',
  ]);
  assert.equal(compiled.status, 0, compiled.stderr);
  const compiledJson = JSON.parse(compiled.stdout);
  assert.deepEqual(compiledJson.report.included.map((i) => i.id), ['range', 'other']);
  assert.equal(compiledJson.report.excluded[0].reason, 'privacy-leak');
  const packageFile = compiledJson.packageFile;
  assert.ok(packageFile.includes(join('packages', 'pkg-buyerA-L1-')));

  const verified = run([bin('verify-proof.mjs'), packageFile, '--run', runDir, '--json']);
  assert.equal(verified.status, 0, verified.stderr);
  const verifyReport = JSON.parse(verified.stdout);
  assert.equal(verifyReport.deliveryCredential, true);
  assert.equal(verifyReport.commitments[0].status, 'minimum');

  // 撤回 range 后用 check-scope 复核产品范围。
  const revoked = run([bin('revoke-assertion.mjs'), '--id', 'range', '--run', runDir, '--json']);
  assert.equal(revoked.status, 0, revoked.stderr);

  const scope = run([
    bin('check-scope.mjs'),
    '--recipient', 'buyerA',
    '--lot', 'L1',
    '--run', runDir,
    '--json',
  ]);
  assert.equal(scope.status, 0, scope.stderr);
  const scopeReport = JSON.parse(scope.stdout);
  const states = Object.fromEntries(scopeReport.assertions.map((a) => [a.assertionId, a.state]));
  assert.equal(states.range, 'revoked');
  assert.equal(states.other, 'valid');
  assert.equal(scopeReport.currentCredential, true);
});

test('scenario CLI 执行种子 requests 脚本并写出结构化记录', async (t) => {
  const dir = await tempDir(t);
  const runDir = join(dir, 'scn');
  const result = run([bin('scenario.mjs'), '--run', runDir]);
  assert.equal(result.status, 0, result.stderr);
  const transcript = JSON.parse(
    await readFile(join(runDir, 'reports', 'seeded-scenario-transcript.json'), 'utf8'),
  );
  assert.equal(transcript.stepCount, 6);
  const lastValidateA = transcript.steps[4];
  const states = Object.fromEntries(lastValidateA.data.assertions.map((a) => [a.id, a.state]));
  assert.equal(states.range, 'revoked');
  assert.equal(states.other, 'valid');
});

test('demo CLI 一键走查生成摘要，终态符合披露与撤回规则', async (t) => {
  const dir = await tempDir(t);
  const runDir = join(dir, 'demo');
  const result = run([bin('run-demo.mjs'), '--run', runDir], { timeout: 120_000 });
  assert.equal(result.status, 0, result.stderr + result.stdout.slice(-2000));
  const summary = JSON.parse(
    await readFile(join(runDir, 'reports', 'inspector-demo-summary.json'), 'utf8'),
  );
  assert.equal(summary.final.buyerA_L1_after_all_revocations.currentCredential, false);
  assert.deepEqual(summary.final.buyerA_L1_after_all_revocations.affectedCommitments, [
    'buyerA@L1: recycled>=3',
  ]);
  assert.equal(summary.final.buyerB_L2.currentCredential, true);
  assert.equal(summary.final.ledgerEntries, 3);
});

test('未知接收者的 compile CLI 以退出码 1 和文件名化错误失败', async (t) => {
  const dir = await tempDir(t);
  const result = run([
    bin('compile-proof.mjs'),
    '--recipient', 'ghost',
    '--lot', 'L1',
    '--ids', 'range',
    '--run', join(dir, 'x'),
  ]);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /UNAUTHORIZED_RECIPIENT/);
});

test('help 入口可用', () => {
  const result = run([join(repoRoot, 'src', 'cli.mjs'), 'help']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /compile/);
  assert.match(result.stdout, /check/);
  assert.match(result.stdout, /demo/);
});
