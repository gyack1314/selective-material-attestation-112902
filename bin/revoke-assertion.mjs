#!/usr/bin/env node
// 撤回通知签发入口：node bin/revoke-assertion.mjs --id range
import { main } from '../src/cli.mjs';

main(['revoke', ...process.argv.slice(2)]).then((code) => {
  process.exitCode = code ?? 0;
});
