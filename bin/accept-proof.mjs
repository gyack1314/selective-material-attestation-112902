#!/usr/bin/env node
// 验收入口：查验通过后把当时依据追加进不可变验收台账。
// node bin/accept-proof.mjs build/proof/packages/pkg-....json
import { main } from '../src/cli.mjs';

main(['accept', ...process.argv.slice(2)]).then((code) => {
  process.exitCode = code ?? 0;
});
