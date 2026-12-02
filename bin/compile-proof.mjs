#!/usr/bin/env node
// 编译入口：node bin/compile-proof.mjs --recipient buyerA --lot L1 --ids storage,range,other
import { main } from '../src/cli.mjs';

main(['compile', ...process.argv.slice(2)]).then((code) => {
  process.exitCode = code ?? 0;
});
