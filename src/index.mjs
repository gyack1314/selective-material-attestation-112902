// 可复用库的公共入口：编译、验证、验收、场景演练与基础求解/分析。
export {
  parseFact,
  solve,
  analyzeCommitment,
  analyzeDisclosure,
  findMinimalPinningSets,
  constraintKey,
  FactParseError,
  SolveLimitError,
} from './facts.mjs';
export {
  buildTrustRegistry,
  signObject,
  verifyObjectSignature,
  sourceKeyPair,
  factoryKeyPair,
  canonicalJson,
  sha256Text,
} from './trust.mjs';
export { loadMaterials, MaterialError, offerIndex } from './load.mjs';
export { compileProof, CompileError } from './compile.mjs';
export { verifyPackage, evaluateScope, verifyRevocationNotice, VerifyError } from './verify.mjs';
export { acceptPackage, issueRevocation } from './actions.mjs';
export { createRunContext } from './runner.mjs';
export { runSeededScenario, runInspectorDemo, renderDemo } from './scenario.mjs';
export * as store from './store.mjs';
