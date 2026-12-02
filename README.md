# 环境声明的选择性披露与验收回执编译

一家零件厂需要向两个采购方证明再生料比例达标。合作方可以看到比例区间和第三方确认，
却不能看到细配方。采购方手里的资料若跨包合看，两份“看似安全”的证据可能刚好把保护项
唯一推回配方。本项目用纯 Node.js（仅内置模块，Node 22）实现一条可重复、可离线验证的
编译—查验—验收链路，并附带完整合成演练。

数值是离散的合成材料份额。`protected` 的可辨认性按本例明示的事实集合与接收者**能同时
持有**的资料（旧包 + 新包）判断。陈述包只包含范围、来源凭据及批次关联；第三方签记使用
Node.js 内置 Ed25519 本地机制，无需外部身份服务或网络。撤回只影响当前采信，不等于接收人
忘记持有过的内容。

## 资料文件的角色（重要）

`inputs/` 下两个 JSON 的文件名与直觉相反，加载器按**内容形状自动识别角色**，命令行也可用
`--input-dir` 指向同构目录或用 `--declaration/--contract` 显式指定：

| 文件 | 角色 | 关键内容 |
| --- | --- | --- |
| `inputs/policy.json` | **材料声明（源规则）** | `unknowns` 事实范围、`protected` 保护项、`threshold` 交付阈值、`offers` 可公开证据投影（含 `fact`/`cost`）、`admittedSources` 准入来源、`receiptLimit` 包容量 |
| `inputs/case.json` | **披露合同 + 场景脚本** | `lots` 批次、`holders` 授权接收者及其旧持有断言、`requests` 演练脚本、`sources` 断言→来源映射、`available` 每批可用证词 |

资料入口 `inspect-inputs.mjs` 仍只检查文件存在与 JSON 外层格式（其测试保持通过）。

## 本地运行

使用 Node.js 22 和 npm 安装锁定环境、检查资料并运行测试：

```sh
npm ci --ignore-scripts --no-audit --no-fund
node inspect-inputs.mjs
npm test
```

一键查看完整检验员走查（编译 A/B → 离线查验 → 撤回 `range` → 重查 → 补交 `retested`
→ 二次撤回 → 范围丧失与影响隔离 → 台账留存）：

```sh
npm run demo            # 产物与可读记录写入 build/demo/
```

原样执行合同里的 6 步 `requests` 脚本：

```sh
npm run scenario        # 产物与转录写入 build/scenario/
```

## 可重复使用的三个入口（外加范围复核与撤回）

所有命令都支持 `--json` 输出机器可读报告；默认资料目录为内置 `inputs/`，默认运行目录
`build/proof`（`scenario`→`build/scenario`，`demo`→`build/demo`）。

```sh
# 1) 编译：材料声明 + 披露合同 + 接收者当前持有 -> 签名证明包
node bin/compile-proof.mjs \
  --recipient buyerA --lot L1 \
  --ids storage,range,other \
  --run build/proof --json

# 2) 验证：采购端断网查验一个包（包内自带声明范围与来源公钥）
node bin/verify-proof.mjs build/proof/packages/pkg-buyerA-L1-001.json --run build/proof

# 3) 验收：查验通过后把“当时依据”追加进不可变台账
node bin/accept-proof.mjs build/proof/packages/pkg-buyerA-L1-001.json --run build/proof

# 4) 采购端重新查一项产品的可验范围（聚合该接收者×批次手里所有包 + 撤回状态）
node bin/check-scope.mjs --recipient buyerA --lot L1 --run build/demo

# 5) 签发撤回通知（由断言来源的本地 Ed25519 键签名）
node bin/revoke-assertion.mjs --id range --run build/proof --reason "lab1 撤回"
```

npm 脚本等价：`npm run compile -- --recipient ...`、`npm run verify -- <pkg>`、
`npm run accept -- <pkg>`、`npm run check -- --recipient buyerA --lot L1`、
`npm run revoke -- --id range`。

库接口见 `src/index.mjs`，可直接 `import { compileProof, verifyPackage, evaluateScope,
runSeededScenario, runInspectorDemo, loadMaterials } from './src/index.mjs'`。

## 核心语义

### 事实语言与可能世界

`offer.fact` 是受限的线性约束：`recycled>=3`、`recycled=3`、`binder+recycled=7`
（支持 `= != > >= < <=` 与变量求和）。求解器在 `unknowns` 的离散取值域上回溯枚举全部
满足约束的赋值（可能世界），规模超上限会显式报错。

### 承诺的三种结论

对每个 `threshold`（本例 `recycled>=3`），只依据**当前有效**证据分类：

- `precise`（有精确结论）：目标变量在所有可能世界中唯一取值且达标，如 `recycled=3`；
- `minimum`（仅能证最低量）：所有可能世界都达标但取值不止一个，如 `recycled>=3`
  → 可能值 `[3,4,5]`；
- `unproven`（确实未证）：存在不达标世界、证据为空或相互矛盾。

### 披露限制（按接收者能同时持有的资料判定）

编译时把 **接收者旧持有（`holders`/运行态 holdings，含旧包断言）＋ 本包已收录候选
＋ 当前候选** 的全部事实合看；若任一 `protected` 变量在合看后只剩一个可能值，该候选
被剔除并记录原因与**极小锁定组合**。

本例的关键判定：

- `r`（`binder+recycled=7`）单独：`binder∈{2,3,4,5}`，不锁定；
- `r + range/other`（`recycled>=3`）：`binder∈{2,3,4}`，仍不锁定；
- `r + storage`（`recycled=3`）：唯一解 `binder=4` —— 极小锁定组合正是 `{r, storage}`。

因此 buyerA 的请求 `[storage, range, other]` 中，`storage` 被编译闸门剔除
（`privacy-leak`），实际放行 `range@lab1` 与 `other@lab2`：两份投影相同但来源独立，
构成可互相替代的依据；放行集合合看 `binder∈{2,3,4}`，披露安全。buyerB 无旧持有，
`storage` 可直接收录，得到 `recycled=3` 的精确结论且 `binder∈{2,3,4,5}`。

### 容量

`receiptLimit=3` 同时作为回执条数上限与 `cost` 权重预算（每条投影有正整数 `cost`：
精确证据 `storage`/`r`/`retested` 权重 2，区间证据 `range`/`other` 权重 1）。
超重或超条的候选以 `capacity` 原因剔除；编译器**不会**自动用同事实/同名的其他断言顶替
——`range` 不属于 L2 可用证词时，对 buyerB×L2 的请求直接抛
`EVIDENCE_NOT_AVAILABLE_FOR_LOT`，只在错误详情里列出同投影候选供调用方显式选择。

### 签名、离线验证与撤回

- 每个断言由其来源（`policy.sources[id]` → `admittedSources`）的确定性本地 Ed25519
  密钥签记；证明包再由工厂封签。包内嵌入公钥与规范化约束，因此**只拿到包文件**即可
  完成验签、来源准入、批次绑定、承诺推导与披露合看；提供 `trust/registry.json` 时还会
  把包内公钥钉扎到可信注册表。篡改任何字段都会使对应签名或整包封签失败。
- 撤回通知由同一来源签名，查验时先验通知签名再按 `targetAssertionId + source (+lot)`
  匹配；无效/伪造通知不产生撤回效果。
- 撤回**只改变当前采信**：隐私合看仍把已撤回投影视为接收者所知内容（他们手里有包），
  而承诺推导只计 `valid` 断言。

### 撤回后的验收与影响隔离

- 验收台账 `ledger/acceptance-ledger.jsonl` 只追加；每条验收记录保存当时的承诺分类、
  披露结论与逐条依据状态。旧验收永不改写。
- `check-scope` 聚合某 `接收者×批次` 手里所有包，输出每条断言状态、按规范化投影分组的
  依据（`single-basis` / `independent-alternatives` / `alternative-after-revocation` /
  `none-valid`）、当前承诺与合看结论、`currentCredential` 及 `affectedCommitments`。
- 种子脚本中撤回 `range` 后，buyerA×L1 的 `range` 变 `revoked`，但独立来源 `lab2` 的
  `other` 仍有效，承诺以 `minimum` 继续成立——报告明确区分“被撤回的原样证据”与
  “仍有效的独立替代依据”；buyerB×L2 的 `storage` 不受影响。
- 完整走查进一步撤回 `other` 与补交的 `retested` 后，buyerA×L1 才真正失去充分证明，
  `currentCredential=false` 且受影响承诺精确为 `buyerA@L1: recycled>=3`；旧验收
  `acc-buyerA-L1-001/002` 保留当时依据，但不再被当作当前可交货凭据；buyerB×L2 仍为
  精确结论、凭据成立。

## 目录结构

```
inputs/                 种子资料（材料声明 policy.json + 合同 case.json，只读）
inspect-inputs.mjs      资料外层检查入口（种子）
src/
  facts.mjs             事实语言解析、离散求解、承诺分类、保护项唯一性/极小锁定组合
  trust.mjs             确定性 Ed25519 本地 PKI、规范化 JSON 签名/验签、注册表
  load.mjs              资料加载、深度校验、按内容自动识别两个文件角色
  compile.mjs           编译闸门（授权/批次/可用性/容量/披露）与签名包生成
  verify.mjs            单包离线查验、撤回验签、跨包 scope 聚合
  actions.mjs           验收记录追加、撤回通知签发
  store.mjs             运行目录：注册表/包/持有状态/撤回存储/补充叠加/JSONL 台账
  runner.mjs            有状态场景运行器（交付/查验/复核/撤回/补交）
  scenario.mjs           种子 requests 脚本 + 检验员完整走查
  format.mjs            中文终端报告
  cli.mjs               统一命令行
  index.mjs             公共库 API
bin/                    可直接执行的编译/验证/验收/复核/撤回/场景/演示入口
test/                   node:test 套件（事实引擎、端到端规则、CLI 子进程）
build/                  运行产物（gitignore）：包、通知、状态、台账、报告
```

## 测试

```sh
npm test                # 25 个用例：3 个种子资料检查 + 22 个本项目用例
```

覆盖：事实解析与求解；三种承诺分类；`{r,storage}` 锁定 `binder=4` 与极小组合；
编译剔除与放行集合；包自包含离线验证与篡改检测；编译确定性；未授权接收者/批次证词缺失
报错且不顶替；容量闸门；撤回验签与伪造通知；种子 6 步脚本终态；完整走查的丧失/隔离/
台账留存；以及全部 CLI 入口的子进程链路。

## 离线与可复现说明

项目零运行时依赖（`package-lock.json` 无第三方包），全部密码学使用 `node:crypto`。
合成信任键由来源标识经 SHA-256 派生（Ed25519 确定性签名），场景使用固定时钟与顺序化
包 id，因此 `runSeededScenario`/`runInspectorDemo` 的关键产物可重复；CLI 直接运行时
使用真实时钟与时间戳包名。所有网络无关，可在断网环境完成编译产物的全部查验。
