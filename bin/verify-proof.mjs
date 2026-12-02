#!/usr/bin/env node
// 采购端离线验证入口：node bin/verify-proof.mjs build/proof/packages/pkg-....json
import { main } from '../src/cli.mjs';

main(['verify', ...process.argv.slice(2)]).then((code) => {
  process.exitCode = code ?? 0;
});
