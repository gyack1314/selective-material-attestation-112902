#!/usr/bin/env node
// 采购端产品可验范围复核入口（跨该接收者×批次手里所有包 + 撤回状态）。
// node bin/check-scope.mjs --recipient buyerA --lot L1 --run build/demo
import { main } from '../src/cli.mjs';

main(['check', ...process.argv.slice(2)]).then((code) => {
  process.exitCode = code ?? 0;
});
