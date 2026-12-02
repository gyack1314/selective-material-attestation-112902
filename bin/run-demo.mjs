#!/usr/bin/env node
// 完整检验员走查：初次编译、补交 retested、撤回、重新查验、台账留存。
// node bin/run-demo.mjs [--run build/demo]
import { main } from '../src/cli.mjs';

main(['demo', ...process.argv.slice(2)]).then((code) => {
  process.exitCode = code ?? 0;
});
