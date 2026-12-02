#!/usr/bin/env node
// 执行 inputs/policy.json 中声明的 requests 合成脚本。
import { main } from '../src/cli.mjs';

main(['scenario', ...process.argv.slice(2)]).then((code) => {
  process.exitCode = code ?? 0;
});
